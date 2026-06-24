use luna_base::diagnostic::{Diagnostic, DiagnosticKind};
use luna_base::ids::{ByteSpan, ProtoId};
use luna_base::limits::Limits;
use luna_base::origin::Origin;
use luna_bytecode::raw::{
    ByteString, ChunkMetadata, Constant, DebugInfo, DebugLocal, DialectId, FloatBits, ProtoArena,
    RawChunk, RawInstruction, RawProto, RawUpvalue,
};
use luna_dialect_api::dialect::DialectFamily;
use luna_dialect_api::probe::ProbeResult;
use luna_dialect_api::traits::ChunkFormat;
use luna_reader::{BoundedReader, Endian, ReadError, error::ReadErrorKind};

#[derive(Clone, Copy, Debug, Default)]
pub struct Lua51Format;

#[derive(Clone, Copy, Debug)]
struct Lua51Header {
    endian: Endian,
    int_size: usize,
    size_t_size: usize,
    instruction_size: usize,
    number_size: usize,
}

impl Lua51Format {
    pub const fn new() -> Self {
        Self
    }
}

impl ChunkFormat for Lua51Format {
    fn family(&self) -> DialectFamily {
        DialectFamily::Lua51
    }

    fn probe(&self, prefix: &[u8]) -> ProbeResult {
        if prefix.len() >= 5 && prefix[0..4] == *b"\x1bLua" && prefix[4] == 0x51 {
            ProbeResult::certain(DialectFamily::Lua51, "Lua 5.1 binary chunk header")
        } else {
            ProbeResult::no(DialectFamily::Lua51, "missing Lua 5.1 binary chunk header")
        }
    }

    fn parse(
        &self,
        reader: &mut BoundedReader<'_>,
        limits: &Limits,
    ) -> Result<RawChunk, Diagnostic> {
        let header = read_header(reader)?;
        reader.set_endian(header.endian);
        let mut protos = ProtoArena::new();
        let main = read_proto(reader, limits, header, &mut protos, None, 0)?;

        Ok(RawChunk {
            descriptor: DialectId::Lua51.into(),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "Lua 5.1",
                stripped: false,
            },
        })
    }
}

fn read_header(reader: &mut BoundedReader<'_>) -> Result<Lua51Header, Diagnostic> {
    let signature = read_exact_diag(reader, 4)?;
    if signature != b"\x1bLua" {
        return Err(diag(
            DiagnosticKind::InvalidHeader,
            0,
            "invalid Lua signature",
        ));
    }

    let version = read_u8_diag(reader)?;
    let format = read_u8_diag(reader)?;
    if version != 0x51 || format != 0x00 {
        return Err(diag(
            DiagnosticKind::InvalidHeader,
            reader.offset(),
            "unsupported Lua 5.1 header version or format",
        ));
    }

    let endian = match read_u8_diag(reader)? {
        0 => Endian::Big,
        1 => Endian::Little,
        _ => {
            return Err(diag(
                DiagnosticKind::InvalidHeader,
                reader.offset(),
                "invalid Lua 5.1 endian marker",
            ));
        }
    };

    let int_size = usize::from(read_u8_diag(reader)?);
    if int_size != 4 {
        return Err(diag(
            DiagnosticKind::UnsupportedFeature,
            reader.offset(),
            "Lua 5.1 int width must be 4 bytes",
        ));
    }

    let size_t_size = usize::from(read_u8_diag(reader)?);
    if size_t_size != 4 && size_t_size != 8 {
        return Err(diag(
            DiagnosticKind::UnsupportedFeature,
            reader.offset(),
            "Lua 5.1 size_t width must be 4 or 8 bytes",
        ));
    }

    let instruction_size = usize::from(read_u8_diag(reader)?);
    if instruction_size != 4 {
        return Err(diag(
            DiagnosticKind::UnsupportedFeature,
            reader.offset(),
            "Lua 5.1 instruction width must be 4 bytes",
        ));
    }

    let number_size = usize::from(read_u8_diag(reader)?);
    if number_size != 8 {
        return Err(diag(
            DiagnosticKind::UnsupportedFeature,
            reader.offset(),
            "Lua 5.1 number width must be 8 bytes",
        ));
    }

    let integral_number_flag = read_u8_diag(reader)?;
    if integral_number_flag != 0 {
        return Err(diag(
            DiagnosticKind::UnsupportedFeature,
            reader.offset(),
            "Lua 5.1 integral-number chunks are not supported",
        ));
    }

    Ok(Lua51Header {
        endian,
        int_size,
        size_t_size,
        instruction_size,
        number_size,
    })
}

fn read_proto(
    reader: &mut BoundedReader<'_>,
    limits: &Limits,
    header: Lua51Header,
    protos: &mut ProtoArena,
    parent: Option<ProtoId>,
    depth: usize,
) -> Result<ProtoId, Diagnostic> {
    if depth > limits.max_proto_depth {
        return Err(diag(
            DiagnosticKind::AnalysisBudgetExceeded,
            reader.offset(),
            "Lua 5.1 prototype depth limit exceeded",
        ));
    }
    if protos.len() >= limits.max_proto_count {
        return Err(diag(
            DiagnosticKind::AnalysisBudgetExceeded,
            reader.offset(),
            "Lua 5.1 prototype count limit exceeded",
        ));
    }

    let start = reader.offset();
    let source_name = read_lua_string(reader, header.size_t_size, limits)?;
    let line_defined = Some(read_u32(reader, header.int_size)?);
    let last_line_defined = Some(read_u32(reader, header.int_size)?);
    let nups = read_u8_diag(reader)?;
    let num_params = read_u8_diag(reader)?;
    let vararg_flags = read_u8_diag(reader)?;
    let is_vararg = vararg_flags != 0;
    let max_stack = u16::from(read_u8_diag(reader)?);

    let code_count = checked_count(
        read_u32(reader, header.int_size)? as usize,
        limits.max_instructions,
        reader.offset(),
    )?;
    let mut raw_code = Vec::with_capacity(code_count);
    for _ in 0..code_count {
        let start = reader.offset();
        let word = read_u32(reader, 4)?;
        raw_code.push(RawInstruction {
            word,
            offset: ByteSpan::new(start, header.instruction_size),
        });
    }

    let constants = read_constants(reader, header, limits)?;

    let child_count = checked_count(
        read_u32(reader, header.int_size)? as usize,
        limits.max_proto_count,
        reader.offset(),
    )?;
    let inserted = protos.push(RawProto {
        parent,
        source_name,
        line_defined,
        last_line_defined,
        num_params,
        is_vararg,
        vararg_flags,
        max_stack,
        raw_code,
        constants,
        number_constant_start: None,
        upvalues: vec![RawUpvalue { raw: 0 }; usize::from(nups)],
        children: Vec::new(),
        debug: DebugInfo::default(),
        origin: ByteSpan::new(start, 0),
    });

    let mut children = Vec::with_capacity(child_count);
    for _ in 0..child_count {
        children.push(read_proto(
            reader,
            limits,
            header,
            protos,
            Some(inserted),
            depth + 1,
        )?);
    }

    let lines = read_line_info(reader, header, limits)?;
    let locals = read_debug_locals(reader, header, limits)?;
    let upvalue_names = read_debug_strings(
        reader,
        header.size_t_size,
        header.int_size,
        limits.max_constants,
        limits.max_string_bytes,
    )?;

    let proto = protos.get_mut(inserted).ok_or_else(|| {
        diag(
            DiagnosticKind::InvalidCount,
            reader.offset(),
            "inserted Lua 5.1 prototype id is missing from arena",
        )
    })?;
    proto.children = children;
    proto.debug = DebugInfo {
        line_info_count: lines.len(),
        lines,
        local_count: locals.len(),
        locals,
        upvalue_name_count: upvalue_names.len(),
        upvalue_names,
    };
    proto.origin = ByteSpan::new(start, reader.offset().saturating_sub(start));

    Ok(inserted)
}

fn read_constants(
    reader: &mut BoundedReader<'_>,
    header: Lua51Header,
    limits: &Limits,
) -> Result<Vec<Constant>, Diagnostic> {
    let count = checked_count(
        read_u32(reader, header.int_size)? as usize,
        limits.max_constants,
        reader.offset(),
    )?;
    let mut constants = Vec::with_capacity(count);

    for _ in 0..count {
        let tag = read_u8_diag(reader)?;
        let constant = match tag {
            0 => Constant::Nil,
            1 => Constant::Boolean(read_u8_diag(reader)? != 0),
            3 => Constant::Number(FloatBits(read_number_bits(reader, header.number_size)?)),
            4 => {
                let bytes = read_lua_string(reader, header.size_t_size, limits)?;
                Constant::String(bytes.unwrap_or(ByteString(Vec::new())))
            }
            unsupported => {
                return Err(diag(
                    DiagnosticKind::InvalidConstant,
                    reader.offset(),
                    format!("unsupported Lua 5.1 constant tag {unsupported}"),
                ));
            }
        };
        constants.push(constant);
    }

    Ok(constants)
}

fn read_lua_string(
    reader: &mut BoundedReader<'_>,
    size_t_size: usize,
    limits: &Limits,
) -> Result<Option<ByteString>, Diagnostic> {
    let start = reader.offset();
    let length = checked_count(
        read_u64_as_usize(reader, size_t_size)?,
        limits.max_string_bytes,
        start,
    )?;

    if length == 0 {
        return Ok(None);
    }

    let raw = read_exact_diag(reader, length)?;
    let payload = lua51_lua_string_payload(raw, start)?;
    Ok(Some(ByteString(payload.to_vec())))
}

fn read_line_info(
    reader: &mut BoundedReader<'_>,
    header: Lua51Header,
    limits: &Limits,
) -> Result<Vec<u32>, Diagnostic> {
    let count = checked_count(
        read_u32(reader, header.int_size)? as usize,
        limits.max_constants,
        reader.offset(),
    )?;
    let mut lines = Vec::with_capacity(count);
    for _ in 0..count {
        lines.push(read_u32(reader, header.int_size)?);
    }
    Ok(lines)
}

fn read_debug_locals(
    reader: &mut BoundedReader<'_>,
    header: Lua51Header,
    limits: &Limits,
) -> Result<Vec<DebugLocal>, Diagnostic> {
    let count = checked_count(
        read_u32(reader, header.int_size)? as usize,
        limits.max_constants,
        reader.offset(),
    )?;
    let mut locals = Vec::with_capacity(count);
    for _ in 0..count {
        let name = read_lua_string(reader, header.size_t_size, limits)?
            .unwrap_or_else(|| ByteString(Vec::new()));
        let start_pc = read_u32(reader, header.int_size)?;
        let end_pc = read_u32(reader, header.int_size)?;
        locals.push(DebugLocal {
            name,
            start_pc,
            end_pc,
        });
    }
    Ok(locals)
}

fn read_debug_strings(
    reader: &mut BoundedReader<'_>,
    size_t_size: usize,
    count_size: usize,
    count_limit: usize,
    max_string_bytes: usize,
) -> Result<Vec<ByteString>, Diagnostic> {
    let count = checked_count(
        read_u32(reader, count_size)? as usize,
        count_limit,
        reader.offset(),
    )?;
    let string_limits = Limits {
        max_string_bytes,
        ..Limits::default()
    };
    let mut strings = Vec::with_capacity(count);
    for _ in 0..count {
        strings.push(
            read_lua_string(reader, size_t_size, &string_limits)?
                .unwrap_or_else(|| ByteString(Vec::new())),
        );
    }
    Ok(strings)
}

fn lua51_lua_string_payload(bytes: &[u8], offset: usize) -> Result<&[u8], Diagnostic> {
    match bytes.len() {
        0 => Ok(bytes),
        1 => {
            if bytes[0] == 0 {
                Ok(&bytes[0..0])
            } else {
                Err(diag(
                    DiagnosticKind::InvalidHeader,
                    offset,
                    "Lua 5.1 strings with length 1 must contain only a NUL terminator",
                ))
            }
        }
        len => {
            if bytes[len - 1] != 0 {
                Err(diag(
                    DiagnosticKind::InvalidHeader,
                    offset,
                    "Lua 5.1 strings must be NUL-terminated",
                ))
            } else {
                Ok(&bytes[..len - 1])
            }
        }
    }
}

fn read_u32(reader: &mut BoundedReader<'_>, width: usize) -> Result<u32, Diagnostic> {
    checked_u64_to_u32(read_u64(reader, width)?, reader.offset())
}

fn read_u64(reader: &mut BoundedReader<'_>, width: usize) -> Result<u64, Diagnostic> {
    reader
        .read_uint(width)
        .map_err(|error| read_error_to_diag(error, DiagnosticKind::InvalidHeader))
}

fn read_u64_as_usize(reader: &mut BoundedReader<'_>, width: usize) -> Result<usize, Diagnostic> {
    let start = reader.offset();
    let value = read_u64(reader, width)?;
    usize::try_from(value).map_err(|_| {
        diag(
            DiagnosticKind::InvalidCount,
            start,
            "Lua value does not fit usize",
        )
    })
}

fn checked_u64_to_u32(value: u64, offset: usize) -> Result<u32, Diagnostic> {
    u32::try_from(value).map_err(|_| {
        diag(
            DiagnosticKind::InvalidCount,
            offset,
            "Lua value does not fit u32",
        )
    })
}

fn checked_count(value: usize, limit: usize, _offset: usize) -> Result<usize, Diagnostic> {
    if value > limit {
        return Err(diag(
            DiagnosticKind::AnalysisBudgetExceeded,
            _offset,
            "count exceeds configured limit",
        ));
    }
    Ok(value)
}

fn read_number_bits(reader: &mut BoundedReader<'_>, number_size: usize) -> Result<u64, Diagnostic> {
    match number_size {
        4 => Ok(u64::from(read_u32(reader, 4)?)),
        8 => read_u64(reader, 8),
        _ => Err(diag(
            DiagnosticKind::UnsupportedFeature,
            reader.offset(),
            format!("unsupported Lua 5.1 number width {number_size}"),
        )),
    }
}

fn read_u8_diag(reader: &mut BoundedReader<'_>) -> Result<u8, Diagnostic> {
    reader
        .read_u8()
        .map_err(|error| read_error_to_diag(error, DiagnosticKind::TruncatedInput))
}

fn read_exact_diag<'a>(reader: &mut BoundedReader<'a>, len: usize) -> Result<&'a [u8], Diagnostic> {
    reader
        .read_exact(len)
        .map_err(|error| read_error_to_diag(error, DiagnosticKind::TruncatedInput))
}

fn read_error_to_diag(error: ReadError, fallback_kind: DiagnosticKind) -> Diagnostic {
    let kind = match (fallback_kind, error.kind) {
        (DiagnosticKind::InvalidHeader, ReadErrorKind::Overflow) => DiagnosticKind::InvalidHeader,
        (DiagnosticKind::InvalidHeader, _) => DiagnosticKind::TruncatedInput,
        (DiagnosticKind::TruncatedInput, _) => DiagnosticKind::TruncatedInput,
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
    use std::path::Path;
    use std::process::Command;

    fn lua51_empty_chunk() -> Vec<u8> {
        let mut bytes = vec![
            0x1b, b'L', b'u', b'a', 0x51, 0x00, 0x01, 0x04, 0x08, 0x04, 0x08, 0x00,
        ];
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.push(0); // nups
        bytes.push(0); // num_params
        bytes.push(0x02); // is_vararg flags
        bytes.push(2); // max_stack
        bytes.extend_from_slice(&1u32.to_le_bytes()); // code count
        bytes.extend_from_slice(&0x0080_001eu32.to_le_bytes()); // RETURN 0 1
        bytes.extend_from_slice(&0u32.to_le_bytes()); // constants
        bytes.extend_from_slice(&0u32.to_le_bytes()); // child proto count
        bytes.extend_from_slice(&0u32.to_le_bytes()); // lineinfo count
        bytes.extend_from_slice(&0u32.to_le_bytes()); // locals count
        bytes.extend_from_slice(&0u32.to_le_bytes()); // upvalue names count
        bytes
    }

    fn lua51_chunk_with_custom_parts(
        source: &[u8],
        constants: &[&[u8]],
        local_names: &[&[u8]],
        upvalue_names: &[&[u8]],
    ) -> Vec<u8> {
        let mut bytes = vec![
            0x1b, b'L', b'u', b'a', 0x51, 0x00, 0x01, 0x04, 0x08, 0x04, 0x08, 0x00,
        ];

        let source_len = source.len() as u64;
        bytes.extend_from_slice(&source_len.to_le_bytes());
        bytes.extend_from_slice(source);

        bytes.extend_from_slice(&0u32.to_le_bytes()); // line_defined
        bytes.extend_from_slice(&0u32.to_le_bytes()); // last_line_defined
        bytes.push(0); // nups
        bytes.push(0); // num_params
        bytes.push(0x02); // is_vararg flags for main chunk
        bytes.push(2); // max_stack

        bytes.extend_from_slice(&1u32.to_le_bytes()); // code_count
        bytes.extend_from_slice(&0x0080_001eu32.to_le_bytes()); // RETURN

        bytes.extend_from_slice(&(constants.len() as u32).to_le_bytes());
        for constant in constants {
            bytes.push(4); // LUA_TSTRING
            bytes.extend_from_slice(&(constant.len() as u64).to_le_bytes());
            bytes.extend_from_slice(constant);
        }

        bytes.extend_from_slice(&0u32.to_le_bytes()); // child count
        bytes.extend_from_slice(&0u32.to_le_bytes()); // line_info count
        bytes.extend_from_slice(&(local_names.len() as u32).to_le_bytes()); // local count
        for name in local_names {
            bytes.extend_from_slice(&(name.len() as u64).to_le_bytes());
            bytes.extend_from_slice(name);
            bytes.extend_from_slice(&0u32.to_le_bytes()); // startpc
            bytes.extend_from_slice(&0u32.to_le_bytes()); // endpc
        }
        bytes.extend_from_slice(&(upvalue_names.len() as u32).to_le_bytes());
        for name in upvalue_names {
            bytes.extend_from_slice(&(name.len() as u64).to_le_bytes());
            bytes.extend_from_slice(name);
        }

        bytes
    }

    #[test]
    fn probes_lua51_signature() {
        let probe = Lua51Format::new().probe(&lua51_empty_chunk());

        assert_eq!(probe.family, DialectFamily::Lua51);
        assert_eq!(probe.reason, "Lua 5.1 binary chunk header");
        assert_eq!(
            probe.confidence,
            luna_dialect_api::probe::ProbeConfidence::Certain
        );
    }

    #[test]
    fn parses_empty_lua51_main_proto() {
        let input = lua51_empty_chunk();
        let mut reader = BoundedReader::new(&input, Endian::Little);
        let chunk = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap();
        let proto = chunk.protos.get(chunk.main).unwrap();

        assert_eq!(chunk.descriptor.legacy_id(), DialectId::Lua51);
        assert_eq!(proto.vararg_flags, 0x02);
        assert!(proto.is_vararg);
        assert_eq!(proto.max_stack, 2);
        assert_eq!(proto.raw_code.len(), 1);
        assert_eq!(proto.raw_code[0].word, 0x0080_001E);
        assert!(proto.constants.is_empty());
        assert!(proto.children.is_empty());
    }

    #[test]
    fn preserves_lua51_nups_as_placeholder_upvalues() {
        let mut input = lua51_empty_chunk();
        input[28] = 2;
        let mut reader = BoundedReader::new(&input, Endian::Little);

        let chunk = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap();
        let proto = chunk.protos.get(chunk.main).unwrap();

        assert_eq!(proto.upvalues.len(), 2);
        assert!(proto.upvalues.iter().all(|upvalue| upvalue.raw == 0));
    }

    #[test]
    fn rejects_integral_number_lua51_chunks() {
        let mut input = lua51_empty_chunk();
        input[11] = 1;
        let mut reader = BoundedReader::new(&input, Endian::Little);

        let err = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap_err();

        assert_eq!(err.code, DiagnosticKind::UnsupportedFeature);
    }

    #[test]
    fn rejects_lua51_string_without_nul_terminator() {
        let bytes = lua51_chunk_with_custom_parts(&[b'a', 0x01], &[], &[], &[]);
        let mut reader = BoundedReader::new(&bytes, Endian::Little);

        let err = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidHeader);
    }

    #[test]
    fn parses_length_one_lua_string_as_empty() {
        let input = lua51_chunk_with_custom_parts(&[0x00], &[], &[], &[]);
        let mut reader = BoundedReader::new(&input, Endian::Little);
        let chunk = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap();
        let proto = chunk.protos.get(chunk.main).unwrap();
        assert_eq!(proto.source_name, Some(ByteString(Vec::new())));
    }

    #[test]
    fn rejects_constant_string_without_nul_terminator() {
        let bytes = lua51_chunk_with_custom_parts(&[], &[&[b'b', 0x01]], &[], &[]);
        let mut reader = BoundedReader::new(&bytes, Endian::Little);

        let err = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidHeader);
    }

    #[test]
    fn rejects_debug_upvalue_name_over_string_limit() {
        let bytes = lua51_chunk_with_custom_parts(&[], &[], &[], &[&[b'x', 0x00]]);
        let mut reader = BoundedReader::new(&bytes, Endian::Little);
        let limits = Limits {
            max_string_bytes: 1,
            ..Limits::default()
        };

        let err = Lua51Format::new().parse(&mut reader, &limits).unwrap_err();

        assert_eq!(err.code, DiagnosticKind::AnalysisBudgetExceeded);
    }

    #[test]
    fn rejects_debug_local_name_over_string_limit() {
        let bytes = lua51_chunk_with_custom_parts(&[], &[], &[&[b'l', 0x00]], &[]);
        let mut reader = BoundedReader::new(&bytes, Endian::Little);
        let limits = Limits {
            max_string_bytes: 1,
            ..Limits::default()
        };

        let err = Lua51Format::new().parse(&mut reader, &limits).unwrap_err();

        assert_eq!(err.code, DiagnosticKind::AnalysisBudgetExceeded);
    }

    #[test]
    fn rejects_unsupported_number_size_even_without_constants() {
        let mut bytes = lua51_empty_chunk();
        bytes[10] = 4;

        let mut reader = BoundedReader::new(&bytes, Endian::Little);
        let err = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap_err();

        assert_eq!(err.code, DiagnosticKind::UnsupportedFeature);
    }

    #[test]
    fn rejects_unsupported_int_and_size_t_widths_early() {
        let mut invalid_int = lua51_empty_chunk();
        invalid_int[7] = 2;
        let mut invalid_size_t = lua51_empty_chunk();
        invalid_size_t[8] = 3;

        let mut int_reader = BoundedReader::new(&invalid_int, Endian::Little);
        let mut size_t_reader = BoundedReader::new(&invalid_size_t, Endian::Little);

        let int_err = Lua51Format::new()
            .parse(&mut int_reader, &Limits::default())
            .unwrap_err();
        let size_t_err = Lua51Format::new()
            .parse(&mut size_t_reader, &Limits::default())
            .unwrap_err();

        assert_eq!(int_err.code, DiagnosticKind::UnsupportedFeature);
        assert_eq!(size_t_err.code, DiagnosticKind::UnsupportedFeature);
    }

    #[test]
    fn rejects_bad_lua51_signature() {
        let mut bytes = lua51_empty_chunk();
        bytes[0] = 0x00;
        let mut reader = BoundedReader::new(&bytes, Endian::Little);

        let err = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap_err();

        assert_eq!(err.code, DiagnosticKind::InvalidHeader);
    }

    #[test]
    fn parses_non_empty_luac_fixture() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let luac = manifest_dir
            .join("..")
            .join("..")
            .join("lua")
            .join("lua-5.1.5")
            .join("src")
            .join("luac");
        if !Path::new(&luac).exists() {
            return;
        }

        let source_path = "/tmp/luna-lua51-fixture.lua";
        let output_path = "/tmp/luna-lua51-fixture.luac";
        std::fs::write(source_path, "return 1").unwrap();

        let status = Command::new(luac)
            .args(["-o", output_path])
            .arg(source_path)
            .status()
            .ok();

        let status = match status {
            Some(status) => status,
            None => {
                let _ = std::fs::remove_file(source_path);
                return;
            }
        };

        if !status.success() {
            let _ = std::fs::remove_file(source_path);
            let _ = std::fs::remove_file(output_path);
            return;
        }

        let bytes = std::fs::read(output_path).unwrap();
        let mut reader = BoundedReader::new(&bytes, Endian::Little);
        let chunk = Lua51Format::new()
            .parse(&mut reader, &Limits::default())
            .unwrap();
        let proto = chunk.protos.get(chunk.main).unwrap();

        assert!(!proto.raw_code.is_empty());
        assert!(proto.debug.line_info_count > 0);

        let _ = std::fs::remove_file(source_path);
        let _ = std::fs::remove_file(output_path);
    }
}
