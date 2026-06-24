use luna_base::diagnostic::{Diagnostic, DiagnosticKind};
use luna_base::ids::{ByteSpan, ProtoId};
use luna_base::limits::Limits;
use luna_base::origin::Origin;
use luna_bytecode::raw::{
    ByteString, ChunkMetadata, Constant, DebugInfo, DialectId, ProtoArena, RawChunk,
    RawInstruction, RawProto, RawUpvalue,
};
use luna_dialect_api::dialect::DialectFamily;
use luna_dialect_api::probe::ProbeResult;
use luna_dialect_api::traits::ChunkFormat;
use luna_reader::{BoundedReader, Endian, ReadError, error::ReadErrorKind};

const HEADER: &[u8; 4] = b"\x1bLJ\x02";
const FLAG_BE: u64 = 0x01;
const FLAG_STRIP: u64 = 0x02;
const FLAG_FFI: u64 = 0x04;
const FLAG_FR2: u64 = 0x08;
const KNOWN_FLAGS: u64 = FLAG_BE | FLAG_STRIP | FLAG_FFI | FLAG_FR2;

const KGC_CHILD: u64 = 0;
const KGC_TAB: u64 = 1;
const KGC_I64: u64 = 2;
const KGC_U64: u64 = 3;
const KGC_COMPLEX: u64 = 4;
const KGC_STR: u64 = 5;

const KTAB_INT: u64 = 3;
const KTAB_NUM: u64 = 4;
const KTAB_STR: u64 = 5;

#[derive(Clone, Copy, Debug, Default)]
pub struct LuaJit21Format;

#[derive(Clone, Debug)]
struct LuaJit21Header {
    endian: Endian,
    stripped: bool,
    ffi: bool,
    fr2: bool,
    source_name: Option<ByteString>,
}

#[derive(Clone, Debug)]
struct ParsedProto {
    proto: RawProto,
    children: Vec<ProtoId>,
    depth: usize,
}

struct KgcReadContext<'a> {
    payload: &'a [u8],
    payload_start: usize,
    limits: &'a Limits,
    proto_depths: &'a [usize],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TableConstantPosition {
    ArrayValue,
    HashKey,
    HashValue,
}

impl LuaJit21Format {
    pub const fn new() -> Self {
        Self
    }
}

impl ChunkFormat for LuaJit21Format {
    fn family(&self) -> DialectFamily {
        DialectFamily::LuaJit21
    }

    fn probe(&self, prefix: &[u8]) -> ProbeResult {
        if prefix.len() >= HEADER.len() && prefix[..HEADER.len()] == HEADER[..] {
            ProbeResult::certain(
                DialectFamily::LuaJit21,
                "LuaJIT 2.1 raw bytecode dump header",
            )
        } else {
            ProbeResult::no(
                DialectFamily::LuaJit21,
                "missing LuaJIT 2.1 raw bytecode dump header",
            )
        }
    }

    fn parse(
        &self,
        reader: &mut BoundedReader<'_>,
        limits: &Limits,
    ) -> Result<RawChunk, Diagnostic> {
        let header = read_header(reader, limits)?;
        let mut protos = ProtoArena::new();
        let mut proto_stack = Vec::new();
        let mut proto_depths = Vec::new();

        loop {
            let length_offset = reader.offset();
            let payload_len = checked_usize(read_uleb128_diag(reader)?, length_offset)?;
            if payload_len == 0 {
                break;
            }
            if protos.len() >= limits.max_proto_count {
                return Err(diag(
                    DiagnosticKind::AnalysisBudgetExceeded,
                    length_offset,
                    "LuaJIT 2.1 prototype count limit exceeded",
                ));
            }

            let payload_start = reader.offset();
            let payload = read_exact_diag(reader, payload_len)?;
            let parsed = read_proto_payload(
                payload,
                payload_start,
                &header,
                limits,
                &mut proto_stack,
                &proto_depths,
            )?;

            let proto_id = protos.push(parsed.proto);
            if proto_depths.len() != proto_id.0 {
                return Err(diag(
                    DiagnosticKind::InvalidCount,
                    payload_start,
                    "LuaJIT 2.1 prototype depth table is out of sync",
                ));
            }
            proto_depths.push(parsed.depth);

            for child_id in &parsed.children {
                let child = protos.get_mut(*child_id).ok_or_else(|| {
                    diag(
                        DiagnosticKind::InvalidConstant,
                        payload_start,
                        "LuaJIT 2.1 child prototype reference is missing",
                    )
                })?;
                child.parent = Some(proto_id);
            }
            let proto = protos.get_mut(proto_id).ok_or_else(|| {
                diag(
                    DiagnosticKind::InvalidCount,
                    payload_start,
                    "inserted LuaJIT 2.1 prototype id is missing from arena",
                )
            })?;
            proto.children = parsed.children;
            proto_stack.push(proto_id);
        }

        if reader.remaining() != 0 {
            return Err(diag(
                DiagnosticKind::InvalidCount,
                reader.offset(),
                "LuaJIT 2.1 dump has trailing bytes after terminator",
            ));
        }

        let main = match proto_stack.as_slice() {
            [main] => *main,
            [] => {
                return Err(diag(
                    DiagnosticKind::InvalidCount,
                    reader.offset(),
                    "LuaJIT 2.1 dump does not contain a main prototype",
                ));
            }
            _ => {
                return Err(diag(
                    DiagnosticKind::InvalidCount,
                    reader.offset(),
                    "LuaJIT 2.1 dump leaves unlinked child prototypes",
                ));
            }
        };

        let LuaJit21Header {
            endian,
            stripped,
            ffi,
            fr2,
            source_name,
        } = header;
        if let Some(source_name) = source_name {
            let proto = protos.get_mut(main).ok_or_else(|| {
                diag(
                    DiagnosticKind::InvalidCount,
                    reader.offset(),
                    "LuaJIT 2.1 main prototype id is missing from arena",
                )
            })?;
            proto.source_name = Some(source_name);
        }

        Ok(RawChunk {
            descriptor: DialectId::LuaJit21 {
                big_endian: endian == Endian::Big,
                ffi,
                fr2,
            }
            .into(),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "LuaJIT 2.1",
                stripped,
            },
        })
    }
}

fn read_header(
    reader: &mut BoundedReader<'_>,
    limits: &Limits,
) -> Result<LuaJit21Header, Diagnostic> {
    let signature = read_exact_diag(reader, HEADER.len())?;
    if signature != HEADER {
        return Err(diag(
            DiagnosticKind::InvalidHeader,
            0,
            "invalid LuaJIT 2.1 raw bytecode dump header",
        ));
    }

    let flags_offset = reader.offset();
    let flags = read_uleb128_diag(reader)?;
    if flags & !KNOWN_FLAGS != 0 {
        return Err(diag(
            DiagnosticKind::UnsupportedDialectFlag,
            flags_offset,
            format!("unknown LuaJIT 2.1 dump flags 0x{:x}", flags & !KNOWN_FLAGS),
        ));
    }

    let stripped = flags & FLAG_STRIP != 0;
    let source_name = if stripped {
        None
    } else {
        let name_len_offset = reader.offset();
        let name_len = checked_count(
            checked_usize(read_uleb128_diag(reader)?, name_len_offset)?,
            limits.max_string_bytes,
            name_len_offset,
        )?;
        Some(ByteString(read_exact_diag(reader, name_len)?.to_vec()))
    };

    Ok(LuaJit21Header {
        endian: if flags & FLAG_BE != 0 {
            Endian::Big
        } else {
            Endian::Little
        },
        stripped,
        ffi: flags & FLAG_FFI != 0,
        fr2: flags & FLAG_FR2 != 0,
        source_name,
    })
}

fn read_proto_payload(
    payload: &[u8],
    payload_start: usize,
    header: &LuaJit21Header,
    limits: &Limits,
    proto_stack: &mut Vec<ProtoId>,
    proto_depths: &[usize],
) -> Result<ParsedProto, Diagnostic> {
    let mut reader = BoundedReader::new(payload, header.endian);
    let flags = read_u8_diag(&mut reader)?;
    let num_params = read_u8_diag(&mut reader)?;
    let max_stack = u16::from(read_u8_diag(&mut reader)?);
    let numuv = usize::from(read_u8_diag(&mut reader)?);
    let numkgc = checked_count(
        checked_usize(
            read_uleb128_diag(&mut reader)?,
            absolute_offset(payload_start, &reader),
        )?,
        limits.max_constants,
        absolute_offset(payload_start, &reader),
    )?;
    let numkn = checked_count(
        checked_usize(
            read_uleb128_diag(&mut reader)?,
            absolute_offset(payload_start, &reader),
        )?,
        limits.max_constants,
        absolute_offset(payload_start, &reader),
    )?;
    checked_count(
        numkgc.checked_add(numkn).ok_or_else(|| {
            diag(
                DiagnosticKind::InvalidCount,
                absolute_offset(payload_start, &reader),
                "LuaJIT 2.1 constant count overflow",
            )
        })?,
        limits.max_constants,
        absolute_offset(payload_start, &reader),
    )?;
    let numbc = checked_count(
        checked_usize(
            read_uleb128_diag(&mut reader)?,
            absolute_offset(payload_start, &reader),
        )?,
        limits.max_instructions,
        absolute_offset(payload_start, &reader),
    )?;

    let mut debug_len = 0;
    let mut first_line = None;
    let mut num_line = None;
    if !header.stripped {
        debug_len = checked_usize(
            read_uleb128_diag(&mut reader)?,
            absolute_offset(payload_start, &reader),
        )?;
        if debug_len != 0 {
            first_line = Some(checked_u32(
                read_uleb128_diag(&mut reader)?,
                absolute_offset(payload_start, &reader),
            )?);
            num_line = Some(checked_u32(
                read_uleb128_diag(&mut reader)?,
                absolute_offset(payload_start, &reader),
            )?);
        }
    }
    let line_info_count = checked_line_info_count(
        debug_len,
        numbc,
        num_line,
        absolute_offset(payload_start, &reader),
    )?;

    let mut raw_code = Vec::with_capacity(numbc);
    for _ in 0..numbc {
        let start = absolute_offset(payload_start, &reader);
        let word = read_u32_diag(&mut reader)?;
        raw_code.push(RawInstruction {
            word,
            offset: ByteSpan::new(start, 4),
        });
    }

    let mut upvalues = Vec::with_capacity(numuv);
    for _ in 0..numuv {
        upvalues.push(RawUpvalue {
            raw: read_u16_diag(&mut reader)?,
        });
    }

    let mut children = Vec::new();
    let kgc_context = KgcReadContext {
        payload,
        payload_start,
        limits,
        proto_depths,
    };
    let mut constants = read_kgc_constants(
        &kgc_context,
        &mut reader,
        numkgc,
        proto_stack,
        &mut children,
    )?;
    let number_constant_start = constants.len();
    constants.extend(read_knum_constants(
        payload,
        payload_start,
        &mut reader,
        numkn,
    )?);

    let debug_start = absolute_offset(payload_start, &reader);
    read_exact_diag(&mut reader, debug_len)?;
    if reader.remaining() != 0 {
        return Err(diag(
            DiagnosticKind::InvalidCount,
            absolute_offset(payload_start, &reader),
            "LuaJIT 2.1 prototype payload length was not fully consumed",
        ));
    }

    let depth = children
        .iter()
        .filter_map(|child_id| proto_depths.get(child_id.0).copied())
        .max()
        .map_or(0, |child_depth| child_depth.saturating_add(1));
    if depth > limits.max_proto_depth {
        return Err(diag(
            DiagnosticKind::AnalysisBudgetExceeded,
            payload_start,
            "LuaJIT 2.1 prototype depth limit exceeded",
        ));
    }

    Ok(ParsedProto {
        proto: RawProto {
            parent: None,
            source_name: None,
            line_defined: first_line,
            last_line_defined: first_line
                .zip(num_line)
                .map(|(first, count)| first.saturating_add(count)),
            num_params,
            is_vararg: flags & 0x02 != 0,
            vararg_flags: flags,
            max_stack,
            raw_code,
            constants,
            number_constant_start: Some(number_constant_start),
            upvalues,
            children: Vec::new(),
            debug: DebugInfo {
                line_info_count,
                lines: Vec::new(),
                local_count: 0,
                locals: Vec::new(),
                upvalue_name_count: 0,
                upvalue_names: Vec::new(),
            },
            origin: ByteSpan::new(payload_start, debug_start + debug_len - payload_start),
        },
        children,
        depth,
    })
}

fn read_kgc_constants(
    context: &KgcReadContext<'_>,
    reader: &mut BoundedReader<'_>,
    count: usize,
    proto_stack: &mut Vec<ProtoId>,
    children: &mut Vec<ProtoId>,
) -> Result<Vec<Constant>, Diagnostic> {
    let mut constants = Vec::with_capacity(count);
    for _ in 0..count {
        let tag_start = reader.offset();
        let tag = read_uleb128_diag(reader)?;
        match tag {
            KGC_CHILD => {
                let child = proto_stack.pop().ok_or_else(|| {
                    diag(
                        DiagnosticKind::InvalidConstant,
                        absolute_offset(context.payload_start, reader),
                        "LuaJIT 2.1 child prototype stack underflow",
                    )
                })?;
                if context.proto_depths.get(child.0).is_none() {
                    return Err(diag(
                        DiagnosticKind::InvalidConstant,
                        absolute_offset(context.payload_start, reader),
                        "LuaJIT 2.1 child prototype depth is missing",
                    ));
                }
                children.push(child);
                constants.push(Constant::ChildProto(child));
            }
            tag if tag >= KGC_STR => {
                let len = checked_count(
                    checked_usize(
                        tag - KGC_STR,
                        absolute_offset(context.payload_start, reader),
                    )?,
                    context.limits.max_string_bytes,
                    absolute_offset(context.payload_start, reader),
                )?;
                let bytes = read_exact_diag(reader, len)?;
                constants.push(Constant::String(ByteString(bytes.to_vec())));
            }
            KGC_TAB => {
                read_ktab(reader, context.limits, context.payload_start)?;
                constants.push(opaque_from_range(
                    context.payload,
                    tag,
                    tag_start,
                    reader.offset(),
                    context.payload_start,
                )?);
            }
            KGC_I64 | KGC_U64 => {
                let low = read_uleb128_diag(reader)?;
                let high = read_uleb128_diag(reader)?;
                let bits = (high << 32) | low;
                if tag == KGC_I64 {
                    constants.push(Constant::Int64(bits as i64));
                } else {
                    constants.push(Constant::UInt64(bits));
                }
            }
            KGC_COMPLEX => {
                let _ = read_uleb128_diag(reader)?;
                let _ = read_uleb128_diag(reader)?;
                let _ = read_uleb128_diag(reader)?;
                let _ = read_uleb128_diag(reader)?;
                constants.push(opaque_from_range(
                    context.payload,
                    tag,
                    tag_start,
                    reader.offset(),
                    context.payload_start,
                )?);
            }
            other => {
                return Err(diag(
                    DiagnosticKind::InvalidConstant,
                    absolute_offset(context.payload_start, reader),
                    format!("unsupported LuaJIT 2.1 KGC tag {other}"),
                ));
            }
        }
    }
    Ok(constants)
}

fn read_ktab(
    reader: &mut BoundedReader<'_>,
    limits: &Limits,
    payload_start: usize,
) -> Result<(), Diagnostic> {
    let narray = checked_count(
        checked_usize(
            read_uleb128_diag(reader)?,
            absolute_offset(payload_start, reader),
        )?,
        limits.max_constants,
        absolute_offset(payload_start, reader),
    )?;
    let nhash = checked_count(
        checked_usize(
            read_uleb128_diag(reader)?,
            absolute_offset(payload_start, reader),
        )?,
        limits.max_constants,
        absolute_offset(payload_start, reader),
    )?;
    let hash_entries = nhash.checked_mul(2).ok_or_else(|| {
        diag(
            DiagnosticKind::InvalidCount,
            absolute_offset(payload_start, reader),
            "LuaJIT 2.1 table hash entry count overflow",
        )
    })?;
    checked_count(
        narray.checked_add(hash_entries).ok_or_else(|| {
            diag(
                DiagnosticKind::InvalidCount,
                absolute_offset(payload_start, reader),
                "LuaJIT 2.1 table entry count overflow",
            )
        })?,
        limits.max_constants,
        absolute_offset(payload_start, reader),
    )?;

    for _ in 0..narray {
        read_ktabk(
            reader,
            limits,
            payload_start,
            TableConstantPosition::ArrayValue,
        )?;
    }
    for _ in 0..nhash {
        read_ktabk(
            reader,
            limits,
            payload_start,
            TableConstantPosition::HashKey,
        )?;
        read_ktabk(
            reader,
            limits,
            payload_start,
            TableConstantPosition::HashValue,
        )?;
    }
    Ok(())
}

fn read_ktabk(
    reader: &mut BoundedReader<'_>,
    limits: &Limits,
    payload_start: usize,
    position: TableConstantPosition,
) -> Result<(), Diagnostic> {
    let tag = read_uleb128_diag(reader)?;
    match tag {
        0 if position == TableConstantPosition::HashKey => Err(diag(
            DiagnosticKind::InvalidConstant,
            absolute_offset(payload_start, reader),
            "LuaJIT 2.1 table hash keys cannot be nil",
        )),
        0..=2 => Ok(()),
        KTAB_INT => {
            let _ = read_uleb128_diag(reader)?;
            Ok(())
        }
        KTAB_NUM => {
            let _ = read_uleb128_diag(reader)?;
            let _ = read_uleb128_diag(reader)?;
            Ok(())
        }
        tag if tag >= KTAB_STR => {
            let len = checked_count(
                checked_usize(tag - KTAB_STR, absolute_offset(payload_start, reader))?,
                limits.max_string_bytes,
                absolute_offset(payload_start, reader),
            )?;
            read_exact_diag(reader, len)?;
            Ok(())
        }
        other => Err(diag(
            DiagnosticKind::InvalidConstant,
            absolute_offset(payload_start, reader),
            format!("invalid LuaJIT 2.1 table constant tag {other}"),
        )),
    }
}

fn read_knum_constants(
    payload: &[u8],
    payload_start: usize,
    reader: &mut BoundedReader<'_>,
    count: usize,
) -> Result<Vec<Constant>, Diagnostic> {
    let mut constants = Vec::with_capacity(count);
    for _ in 0..count {
        let start = reader.offset();
        let is_number = peek_byte(payload, reader.offset(), payload_start)? & 1 != 0;
        let low = read_uleb128_33(reader, payload_start)?;
        if is_number {
            let _high = read_uleb128_diag(reader)?;
            constants.push(opaque_from_range(
                payload,
                0,
                start,
                reader.offset(),
                payload_start,
            )?);
        } else {
            constants.push(Constant::Integer(i64::from(low as i32)));
        }
    }
    Ok(constants)
}

fn read_uleb128_33(
    reader: &mut BoundedReader<'_>,
    payload_start: usize,
) -> Result<u32, Diagnostic> {
    let start = absolute_offset(payload_start, reader);
    let first = read_u8_diag(reader)?;
    let mut value = u32::from(first >> 1);
    if value >= 0x40 {
        let mut shift = 6_u32;
        value &= 0x3f;
        loop {
            if shift >= 32 {
                return Err(diag(
                    DiagnosticKind::InvalidCount,
                    start,
                    "LuaJIT 2.1 33-bit ULEB128 value exceeds 32 data bits",
                ));
            }
            let byte = read_u8_diag(reader)?;
            if shift == 27 {
                if byte & 0x7f > 0x1f {
                    return Err(diag(
                        DiagnosticKind::InvalidCount,
                        start,
                        "LuaJIT 2.1 33-bit ULEB128 value exceeds 32 data bits",
                    ));
                }
                if byte & 0x80 != 0 {
                    return Err(diag(
                        DiagnosticKind::InvalidCount,
                        start,
                        "LuaJIT 2.1 33-bit ULEB128 continues past 32 data bits",
                    ));
                }
            }
            value |= u32::from(byte & 0x7f).checked_shl(shift).ok_or_else(|| {
                diag(
                    DiagnosticKind::InvalidCount,
                    start,
                    "LuaJIT 2.1 33-bit ULEB128 shift overflow",
                )
            })?;
            if byte & 0x80 == 0 {
                break;
            }
            shift = shift.checked_add(7).ok_or_else(|| {
                diag(
                    DiagnosticKind::InvalidCount,
                    start,
                    "LuaJIT 2.1 33-bit ULEB128 shift overflow",
                )
            })?;
        }
    }
    Ok(value)
}

fn checked_line_info_count(
    debug_len: usize,
    numbc: usize,
    num_line: Option<u32>,
    offset: usize,
) -> Result<usize, Diagnostic> {
    if debug_len == 0 {
        return Ok(0);
    }
    let num_line = num_line.ok_or_else(|| {
        diag(
            DiagnosticKind::InvalidCount,
            offset,
            "LuaJIT 2.1 debug line count is missing",
        )
    })?;
    let line_width = match num_line {
        0..=255 => 1,
        256..=65_535 => 2,
        _ => 4,
    };
    let required_lineinfo_bytes = numbc.checked_mul(line_width).ok_or_else(|| {
        diag(
            DiagnosticKind::InvalidCount,
            offset,
            "LuaJIT 2.1 debug lineinfo byte count overflow",
        )
    })?;
    if debug_len < required_lineinfo_bytes {
        return Err(diag(
            DiagnosticKind::InvalidCount,
            offset,
            format!(
                "LuaJIT 2.1 debug metadata is too short for lineinfo: needs {required_lineinfo_bytes} bytes, has {debug_len}"
            ),
        ));
    }
    Ok(numbc)
}

fn opaque_from_range(
    payload: &[u8],
    tag: u64,
    start: usize,
    end: usize,
    payload_start: usize,
) -> Result<Constant, Diagnostic> {
    if start > end || end > payload.len() {
        return Err(diag(
            DiagnosticKind::InvalidCount,
            payload_start.saturating_add(start),
            "LuaJIT 2.1 opaque constant range is outside the prototype payload",
        ));
    }
    Ok(Constant::Opaque {
        tag,
        bytes: payload[start..end].to_vec(),
    })
}

fn peek_byte(payload: &[u8], offset: usize, payload_start: usize) -> Result<u8, Diagnostic> {
    payload.get(offset).copied().ok_or_else(|| {
        diag(
            DiagnosticKind::TruncatedInput,
            payload_start.saturating_add(offset),
            "truncated LuaJIT 2.1 KNUM constant",
        )
    })
}

fn absolute_offset(payload_start: usize, reader: &BoundedReader<'_>) -> usize {
    payload_start.saturating_add(reader.offset())
}

fn checked_usize(value: u64, offset: usize) -> Result<usize, Diagnostic> {
    usize::try_from(value).map_err(|_| {
        diag(
            DiagnosticKind::InvalidCount,
            offset,
            "LuaJIT 2.1 value does not fit usize",
        )
    })
}

fn checked_u32(value: u64, offset: usize) -> Result<u32, Diagnostic> {
    u32::try_from(value).map_err(|_| {
        diag(
            DiagnosticKind::InvalidCount,
            offset,
            "LuaJIT 2.1 value does not fit u32",
        )
    })
}

fn checked_count(value: usize, limit: usize, offset: usize) -> Result<usize, Diagnostic> {
    if value > limit {
        return Err(diag(
            DiagnosticKind::AnalysisBudgetExceeded,
            offset,
            "count exceeds configured limit",
        ));
    }
    Ok(value)
}

fn read_u8_diag(reader: &mut BoundedReader<'_>) -> Result<u8, Diagnostic> {
    reader
        .read_u8()
        .map_err(|error| read_error_to_diag(error, DiagnosticKind::TruncatedInput))
}

fn read_u16_diag(reader: &mut BoundedReader<'_>) -> Result<u16, Diagnostic> {
    reader
        .read_u16()
        .map_err(|error| read_error_to_diag(error, DiagnosticKind::TruncatedInput))
}

fn read_u32_diag(reader: &mut BoundedReader<'_>) -> Result<u32, Diagnostic> {
    reader
        .read_u32()
        .map_err(|error| read_error_to_diag(error, DiagnosticKind::TruncatedInput))
}

fn read_uleb128_diag(reader: &mut BoundedReader<'_>) -> Result<u64, Diagnostic> {
    reader
        .read_uleb128()
        .map_err(|error| read_error_to_diag(error, DiagnosticKind::InvalidCount))
}

fn read_exact_diag<'a>(reader: &mut BoundedReader<'a>, len: usize) -> Result<&'a [u8], Diagnostic> {
    reader
        .read_exact(len)
        .map_err(|error| read_error_to_diag(error, DiagnosticKind::TruncatedInput))
}

fn read_error_to_diag(error: ReadError, fallback_kind: DiagnosticKind) -> Diagnostic {
    let kind = match (fallback_kind, error.kind) {
        (_, ReadErrorKind::Truncated) => DiagnosticKind::TruncatedInput,
        (DiagnosticKind::InvalidCount, ReadErrorKind::InvalidLeb128) => {
            DiagnosticKind::InvalidCount
        }
        (other, _) => other,
    };

    Diagnostic::new(
        kind,
        Origin::bytes(ByteSpan::new(error.offset.0, 0)),
        error.message,
    )
}

fn diag(kind: DiagnosticKind, offset: usize, message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(kind, Origin::bytes(ByteSpan::new(offset, 0)), message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use luna_base::diagnostic::DiagnosticKind;
    use luna_base::ids::ProtoId;
    use luna_base::limits::Limits;
    use luna_bytecode::raw::{ByteString, Constant, DialectId};
    use luna_dialect_api::probe::ProbeConfidence;
    use luna_dialect_api::traits::ChunkFormat;
    use luna_reader::{BoundedReader, Endian};
    use std::path::Path;
    use std::process::Command;

    fn luajit21_empty_dump() -> Vec<u8> {
        vec![
            0x1b, b'L', b'J', 0x02, 0x0a, // STRIP | FR2
            0x0b, // prototype payload length
            0x02, // proto flags: PROTO_VARARG for main chunk
            0x00, // numparams
            0x01, // framesize
            0x00, // numuv
            0x00, // numkgc
            0x00, // numkn
            0x01, // stored bytecode words = sizebc - 1
            0x4b, 0x00, 0x01, 0x00, // stored BC_RET0 word
            0x00, // dump terminator
        ]
    }

    fn parse(
        input: &[u8],
    ) -> Result<luna_bytecode::raw::RawChunk, luna_base::diagnostic::Diagnostic> {
        let mut reader = BoundedReader::new(input, Endian::Little);
        LuaJit21Format::new().parse(&mut reader, &Limits::default())
    }

    struct ProtoFixture<'a> {
        flags: u8,
        numparams: u8,
        framesize: u8,
        numuv: u8,
        numkgc: u8,
        numkn: u8,
        numbc: u8,
        body: &'a [u8],
    }

    fn proto_payload(fixture: ProtoFixture<'_>) -> Vec<u8> {
        let mut payload = vec![
            fixture.flags,
            fixture.numparams,
            fixture.framesize,
            fixture.numuv,
            fixture.numkgc,
            fixture.numkn,
            fixture.numbc,
        ];
        payload.extend_from_slice(fixture.body);
        payload
    }

    fn stripped_dump_with_payloads(payloads: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0x1b, b'L', b'J', 0x02, 0x0a];
        for payload in payloads {
            bytes.push(payload.len() as u8);
            bytes.extend_from_slice(payload);
        }
        bytes.push(0);
        bytes
    }

    fn nonstripped_dump_with_payloads(name: &[u8], payloads: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0x1b, b'L', b'J', 0x02, 0x08];
        bytes.extend_from_slice(&encode_uleb(name.len() as u64));
        bytes.extend_from_slice(name);
        for payload in payloads {
            bytes.extend_from_slice(&encode_uleb(payload.len() as u64));
            bytes.extend_from_slice(payload);
        }
        bytes.push(0);
        bytes
    }

    fn nonstripped_proto_payload(
        flags: u8,
        numkgc: u8,
        numkn: u8,
        numbc: u8,
        debug: Option<(u64, u64, u64)>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut payload = vec![flags, 0, 1, 0, numkgc, numkn, numbc];
        if let Some((debug_len, first_line, num_line)) = debug {
            payload.extend_from_slice(&encode_uleb(debug_len));
            if debug_len != 0 {
                payload.extend_from_slice(&encode_uleb(first_line));
                payload.extend_from_slice(&encode_uleb(num_line));
            }
        } else {
            payload.push(0);
        }
        payload.extend_from_slice(body);
        payload
    }

    fn encode_uleb(mut value: u64) -> Vec<u8> {
        let mut encoded = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            encoded.push(byte);
            if value == 0 {
                break;
            }
        }
        encoded
    }

    fn encode_knum_int(value: i32) -> Vec<u8> {
        let mut encoded = Vec::new();
        let mut raw = 2_u32.wrapping_mul(value as u32) | ((value as u32) & 0x8000_0000);
        loop {
            let mut byte = (raw & 0x7f) as u8;
            raw >>= 7;
            if raw != 0 {
                byte |= 0x80;
            }
            encoded.push(byte);
            if raw == 0 {
                break;
            }
        }
        if value < 0 {
            let last = encoded.last_mut().unwrap();
            *last = (*last & 7) | (((value as u32) >> 27) as u8 & 0x18);
        }
        encoded
    }

    #[test]
    fn probes_luajit21_signature() {
        let probe = LuaJit21Format::new().probe(&luajit21_empty_dump());

        assert_eq!(probe.confidence, ProbeConfidence::Certain);
        assert_eq!(probe.reason, "LuaJIT 2.1 raw bytecode dump header");
    }

    #[test]
    fn parses_empty_fr2_stripped_dump() {
        let chunk = parse(&luajit21_empty_dump()).unwrap();
        let proto = chunk.protos.get(chunk.main).unwrap();

        assert_eq!(
            chunk.descriptor.legacy_id(),
            DialectId::LuaJit21 {
                big_endian: false,
                ffi: false,
                fr2: true,
            }
        );
        assert_eq!(chunk.metadata.format_name, "LuaJIT 2.1");
        assert!(chunk.metadata.stripped);
        assert!(proto.is_vararg);
        assert_eq!(proto.vararg_flags, 0x02);
        assert_eq!(proto.max_stack, 1);
        assert_eq!(proto.raw_code.len(), 1);
        assert_eq!(proto.raw_code[0].word, 0x0001_004b);
        assert!(proto.constants.is_empty());
    }

    #[test]
    fn rejects_invalid_header() {
        let err = parse(b"\x1bLua").unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidHeader);
    }

    #[test]
    fn rejects_unknown_header_flag() {
        let input = [0x1b, b'L', b'J', 0x02, 0x10, 0x00];
        let err = parse(&input).unwrap_err();

        assert_eq!(err.code, DiagnosticKind::UnsupportedDialectFlag);
    }

    #[test]
    fn rejects_declared_prototype_payload_length_mismatch() {
        let mut input = luajit21_empty_dump();
        input[5] += 1;
        let err = parse(&input).unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidCount);
    }

    #[test]
    fn string_kgc_respects_max_string_bytes() {
        let body = [
            0x4b, 0x00, 0x01, 0x00, // code
            8, b'a', b'b', b'c', // KGC string tag 5 + len 3
        ];
        let payload = proto_payload(ProtoFixture {
            flags: 0x02,
            numparams: 0,
            framesize: 1,
            numuv: 0,
            numkgc: 1,
            numkn: 0,
            numbc: 1,
            body: &body,
        });
        let input = stripped_dump_with_payloads(&[payload]);
        let limits = Limits {
            max_string_bytes: 2,
            ..Limits::default()
        };
        let mut reader = BoundedReader::new(&input, Endian::Little);
        let err = LuaJit21Format::new()
            .parse(&mut reader, &limits)
            .unwrap_err();

        assert_eq!(err.code, DiagnosticKind::AnalysisBudgetExceeded);
    }

    #[test]
    fn links_child_prototypes_to_parent_from_luajit_dump_order() {
        let child_body = [
            0x4b, 0x00, 0x01, 0x00, // code
        ];
        let child = proto_payload(ProtoFixture {
            flags: 0x00,
            numparams: 0,
            framesize: 1,
            numuv: 0,
            numkgc: 0,
            numkn: 0,
            numbc: 1,
            body: &child_body,
        });
        let parent_body = [
            0x4b, 0x00, 0x01, 0x00, // code
            0x00, // KGC child reference
        ];
        let parent = proto_payload(ProtoFixture {
            flags: 0x03,
            numparams: 0,
            framesize: 1,
            numuv: 0,
            numkgc: 1,
            numkn: 0,
            numbc: 1,
            body: &parent_body,
        });
        let input = stripped_dump_with_payloads(&[child, parent]);
        let chunk = parse(&input).unwrap();
        let parent_proto = chunk.protos.get(chunk.main).unwrap();
        let child_proto = chunk.protos.get(ProtoId(0)).unwrap();

        assert_eq!(chunk.main, ProtoId(1));
        assert_eq!(parent_proto.children, vec![ProtoId(0)]);
        assert_eq!(
            parent_proto.constants,
            vec![Constant::ChildProto(ProtoId(0))]
        );
        assert_eq!(child_proto.parent, Some(ProtoId(1)));
    }

    #[test]
    fn decodes_positive_and_negative_knum_integer_constants() {
        let mut body = vec![
            0x4b, 0x00, 0x01, 0x00, // code
        ];
        body.extend_from_slice(&encode_knum_int(42));
        body.extend_from_slice(&encode_knum_int(-7));
        let payload = proto_payload(ProtoFixture {
            flags: 0x02,
            numparams: 0,
            framesize: 1,
            numuv: 0,
            numkgc: 0,
            numkn: 2,
            numbc: 1,
            body: &body,
        });
        let input = stripped_dump_with_payloads(&[payload]);
        let chunk = parse(&input).unwrap();
        let proto = chunk.protos.get(chunk.main).unwrap();

        assert_eq!(
            proto.constants,
            vec![Constant::Integer(42), Constant::Integer(-7)]
        );
    }

    #[test]
    fn optional_local_luajit_dump_parses_when_binary_exists() {
        let luajit = Path::new("lua/luajit-2.1/src/luajit");
        if !luajit.exists() {
            return;
        }

        let source = "/tmp/luna_luajit21_fixture.lua";
        let output = "/tmp/luna_luajit21_fixture.bc";
        let cleanup = || {
            let _ = std::fs::remove_file(source);
            let _ = std::fs::remove_file(output);
        };
        cleanup();
        std::fs::write(source, "local x = 41; return x + 1\n").unwrap();
        let status = Command::new(luajit)
            .env("LUA_PATH", "lua/luajit-2.1/src/?.lua;;")
            .env("LUA_CPATH", "lua/luajit-2.1/src/?.so;;")
            .args(["-b", source, output])
            .status();
        if !matches!(status, Ok(status) if status.success()) {
            cleanup();
            return;
        }

        let input = match std::fs::read(output) {
            Ok(input) => input,
            Err(_) => {
                cleanup();
                return;
            }
        };
        cleanup();
        let chunk = parse(&input).unwrap();

        assert_eq!(chunk.metadata.format_name, "LuaJIT 2.1");
        assert!(!chunk.protos.is_empty());
    }

    #[test]
    fn preserves_string_kgc_bytes() {
        let body = [
            0x4b, 0x00, 0x01, 0x00, // code
            8, b'a', 0xff, b'c', // KGC string tag 5 + len 3
        ];
        let payload = proto_payload(ProtoFixture {
            flags: 0x02,
            numparams: 0,
            framesize: 1,
            numuv: 0,
            numkgc: 1,
            numkn: 0,
            numbc: 1,
            body: &body,
        });
        let input = stripped_dump_with_payloads(&[payload]);
        let chunk = parse(&input).unwrap();
        let proto = chunk.protos.get(chunk.main).unwrap();

        assert_eq!(
            proto.constants,
            vec![Constant::String(ByteString(vec![b'a', 0xff, b'c']))]
        );
    }

    #[test]
    fn rejects_non_stripped_debug_len_shorter_than_lineinfo_bytes() {
        let body = [
            0x4b, 0x00, 0x01, 0x00, // code word 1
            0x4b, 0x00, 0x01, 0x00, // code word 2
            0x00, 0x00, 0x00, // debug bytes, but numline 300 needs 2 bytes per word
        ];
        let payload = nonstripped_proto_payload(0x02, 0, 0, 2, Some((3, 10, 300)), &body);
        let input = nonstripped_dump_with_payloads(b"debug-short", &[payload]);
        let err = parse(&input).unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidCount);
    }

    #[test]
    fn reports_line_info_count_when_non_stripped_debug_has_lineinfo_bytes() {
        let body = [
            0x4b, 0x00, 0x01, 0x00, // code word 1
            0x4b, 0x00, 0x01, 0x00, // code word 2
            0x00, 0x00, 0x00, 0x00, // debug bytes for two 16-bit lineinfo entries
        ];
        let payload = nonstripped_proto_payload(0x02, 0, 0, 2, Some((4, 10, 300)), &body);
        let input = nonstripped_dump_with_payloads(b"debug-ok", &[payload]);
        let chunk = parse(&input).unwrap();
        let proto = chunk.protos.get(chunk.main).unwrap();

        assert_eq!(proto.debug.line_info_count, 2);
    }

    #[test]
    fn rejects_knum_uleb128_33_with_more_than_32_data_bits() {
        let body = [
            0x4b, 0x00, 0x01, 0x00, // code
            0xfe, 0xff, 0xff, 0xff, 0x20, // integer ULEB33 with bit 32 set
        ];
        let payload = proto_payload(ProtoFixture {
            flags: 0x02,
            numparams: 0,
            framesize: 1,
            numuv: 0,
            numkgc: 0,
            numkn: 1,
            numbc: 1,
            body: &body,
        });
        let input = stripped_dump_with_payloads(&[payload]);
        let err = parse(&input).unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidCount);
    }

    #[test]
    fn rejects_knum_uleb128_33_continuation_at_32_bit_boundary() {
        let body = [
            0x4b, 0x00, 0x01, 0x00, // code
            0xfe, 0xff, 0xff, 0xff, 0x9f, 0x00,
        ];
        let payload = proto_payload(ProtoFixture {
            flags: 0x02,
            numparams: 0,
            framesize: 1,
            numuv: 0,
            numkgc: 0,
            numkn: 1,
            numbc: 1,
            body: &body,
        });
        let input = stripped_dump_with_payloads(&[payload]);
        let err = parse(&input).unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidCount);
    }

    #[test]
    fn non_stripped_source_name_is_attached_only_to_main_proto() {
        let name = vec![b'x'; 1024];
        let child_body = [
            0x4b, 0x00, 0x01, 0x00, // code
        ];
        let child = nonstripped_proto_payload(0x00, 0, 0, 1, None, &child_body);
        let parent_body = [
            0x4b, 0x00, 0x01, 0x00, // code
            0x00, // KGC child reference
        ];
        let parent = nonstripped_proto_payload(0x03, 1, 0, 1, None, &parent_body);
        let input = nonstripped_dump_with_payloads(&name, &[child, parent]);
        let chunk = parse(&input).unwrap();
        let child_proto = chunk.protos.get(ProtoId(0)).unwrap();
        let main_proto = chunk.protos.get(chunk.main).unwrap();

        assert_eq!(chunk.main, ProtoId(1));
        assert_eq!(child_proto.source_name, None);
        assert_eq!(main_proto.source_name, Some(ByteString(name)));
    }

    #[test]
    fn rejects_nil_kgc_table_hash_key() {
        let body = [
            0x4b, 0x00, 0x01, 0x00, // code
            0x01, // KGC table tag
            0x00, // narray
            0x01, // nhash
            0x00, // nil hash key
            0x02, // true hash value
        ];
        let payload = proto_payload(ProtoFixture {
            flags: 0x02,
            numparams: 0,
            framesize: 1,
            numuv: 0,
            numkgc: 1,
            numkn: 0,
            numbc: 1,
            body: &body,
        });
        let input = stripped_dump_with_payloads(&[payload]);
        let err = parse(&input).unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidConstant);
    }
}
