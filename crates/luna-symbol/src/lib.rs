use luna_base::ids::ProtoId;
use luna_mir::Slot;
use std::collections::BTreeMap;
use std::ops::Range;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SymbolId(pub usize);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CellId(pub usize);

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SymbolTables {
    tables: BTreeMap<ProtoId, SymbolTable>,
}

impl SymbolTables {
    pub fn new() -> Self {
        Self {
            tables: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, table: SymbolTable) {
        self.tables.insert(table.proto, table);
    }

    pub fn table(&self, proto: ProtoId) -> Option<&SymbolTable> {
        self.tables.get(&proto)
    }

    pub fn table_mut(&mut self, proto: ProtoId) -> Option<&mut SymbolTable> {
        self.tables.get_mut(&proto)
    }

    pub fn iter(&self) -> impl Iterator<Item = (ProtoId, &SymbolTable)> + '_ {
        self.tables.iter().map(|(proto, table)| (*proto, table))
    }

    pub fn display_name(&self, proto: ProtoId, symbol: SymbolId) -> Option<String> {
        self.table(proto).map(|table| table.display_name(symbol))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SymbolTable {
    pub proto: ProtoId,
    symbols: Vec<Symbol>,
    slot_bindings: Vec<SlotBinding>,
    captures: Vec<CaptureBinding>,
    cells: Vec<Cell>,
}

impl SymbolTable {
    pub fn new(proto: ProtoId) -> Self {
        Self {
            proto,
            symbols: Vec::new(),
            slot_bindings: Vec::new(),
            captures: Vec::new(),
            cells: Vec::new(),
        }
    }

    pub fn define_debug_local(
        &mut self,
        slot: Slot,
        name: impl Into<String>,
        lifetime: Range<u32>,
    ) -> SymbolId {
        let symbol = self.push_symbol(name.into(), SymbolKind::Local { slot });
        self.slot_bindings.push(SlotBinding {
            slot,
            lifetime,
            symbol,
        });
        symbol
    }

    pub fn define_stripped_slot_web(&mut self, slot: Slot, lifetime: Range<u32>) -> SymbolId {
        let conflicts = self
            .slot_bindings
            .iter()
            .filter(|binding| binding.slot == slot && ranges_overlap(&binding.lifetime, &lifetime))
            .count();
        let name = if conflicts == 0 {
            format!("r{}", slot.0)
        } else {
            format!("r{}_{}", slot.0, conflicts)
        };
        let symbol = self.push_symbol(name, SymbolKind::Temporary { slot });
        self.slot_bindings.push(SlotBinding {
            slot,
            lifetime,
            symbol,
        });
        symbol
    }

    pub fn promote_to_cell(&mut self, symbol: SymbolId, child: ProtoId, upvalue: u16) -> CellId {
        let cell = match self.cell_for_symbol(symbol) {
            Some(cell) => cell,
            None => {
                let cell = CellId(self.cells.len());
                self.cells.push(Cell { id: cell, symbol });
                if let Some(symbol_entry) = self.symbols.get_mut(symbol.0) {
                    symbol_entry.kind = SymbolKind::CapturedLocal { cell };
                }
                cell
            }
        };
        let capture = CaptureBinding {
            cell,
            child,
            upvalue,
        };
        if !self.captures.contains(&capture) {
            self.captures.push(capture);
        }
        cell
    }

    pub fn symbol_for_slot_at(&self, slot: Slot, pc: u32) -> Option<SymbolId> {
        self.slot_bindings
            .iter()
            .filter(|binding| {
                binding.slot == slot && binding.lifetime.start <= pc && pc < binding.lifetime.end
            })
            .min_by_key(|binding| {
                let priority = self
                    .kind(binding.symbol)
                    .map(symbol_binding_priority)
                    .unwrap_or(usize::MAX);
                let span = binding.lifetime.end.saturating_sub(binding.lifetime.start);
                (priority, span, binding.symbol.0)
            })
            .map(|binding| binding.symbol)
    }

    pub fn cell_for_symbol(&self, symbol: SymbolId) -> Option<CellId> {
        self.cells
            .iter()
            .find(|cell| cell.symbol == symbol)
            .map(|cell| cell.id)
    }

    pub fn name(&self, symbol: SymbolId) -> Option<&str> {
        self.symbols
            .get(symbol.0)
            .map(|symbol| symbol.name.as_str())
    }

    pub fn display_name(&self, symbol: SymbolId) -> String {
        self.name(symbol)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("sym{}", symbol.0))
    }

    pub fn rename_symbol(&mut self, symbol: SymbolId, name: impl Into<String>) -> bool {
        let Some(symbol) = self.symbols.get_mut(symbol.0) else {
            return false;
        };
        symbol.name = name.into();
        true
    }

    pub fn kind(&self, symbol: SymbolId) -> Option<&SymbolKind> {
        self.symbols.get(symbol.0).map(|symbol| &symbol.kind)
    }

    pub fn symbol_ids(&self) -> impl Iterator<Item = SymbolId> + '_ {
        self.symbols.iter().map(|symbol| symbol.id)
    }

    pub fn captures(&self) -> &[CaptureBinding] {
        &self.captures
    }

    fn push_symbol(&mut self, name: String, kind: SymbolKind) -> SymbolId {
        let id = SymbolId(self.symbols.len());
        self.symbols.push(Symbol { id, name, kind });
        id
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Symbol {
    pub id: SymbolId,
    pub name: String,
    pub kind: SymbolKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SymbolKind {
    Local { slot: Slot },
    Temporary { slot: Slot },
    Upvalue { upvalue: u16 },
    CapturedLocal { cell: CellId },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlotBinding {
    pub slot: Slot,
    pub lifetime: Range<u32>,
    pub symbol: SymbolId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cell {
    pub id: CellId,
    pub symbol: SymbolId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureBinding {
    pub cell: CellId,
    pub child: ProtoId,
    pub upvalue: u16,
}

fn ranges_overlap(left: &Range<u32>, right: &Range<u32>) -> bool {
    left.start < right.end && right.start < left.end
}

fn symbol_binding_priority(kind: &SymbolKind) -> usize {
    match kind {
        SymbolKind::Local { .. } | SymbolKind::CapturedLocal { .. } => 0,
        SymbolKind::Upvalue { .. } => 1,
        SymbolKind::Temporary { .. } => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luna_base::ids::ProtoId;
    use luna_mir::Slot;

    #[test]
    fn debug_local_lifetime_maps_only_active_values_to_symbol() {
        let mut table = SymbolTable::new(ProtoId(0));
        let local = table.define_debug_local(Slot(0), "answer", 2..5);

        assert_eq!(table.symbol_for_slot_at(Slot(0), 1), None);
        assert_eq!(table.symbol_for_slot_at(Slot(0), 2), Some(local));
        assert_eq!(table.symbol_for_slot_at(Slot(0), 4), Some(local));
        assert_eq!(table.symbol_for_slot_at(Slot(0), 5), None);
        assert_eq!(table.name(local), Some("answer"));
    }

    #[test]
    fn stripped_register_reuse_creates_distinct_symbols_when_live_ranges_interfere() {
        let mut table = SymbolTable::new(ProtoId(0));
        let first = table.define_stripped_slot_web(Slot(0), 0..4);
        let second = table.define_stripped_slot_web(Slot(0), 2..6);

        assert_ne!(first, second);
        assert_eq!(table.name(first), Some("r0"));
        assert_eq!(table.name(second), Some("r0_1"));
    }

    #[test]
    fn captured_values_promote_to_shared_cell_symbols() {
        let mut table = SymbolTable::new(ProtoId(0));
        let local = table.define_debug_local(Slot(1), "closed", 0..10);
        let cell = table.promote_to_cell(local, ProtoId(1), 0);

        assert_eq!(table.cell_for_symbol(local), Some(cell));
        assert_eq!(
            table.captures(),
            &[CaptureBinding {
                cell,
                child: ProtoId(1),
                upvalue: 0,
            }]
        );
    }

    #[test]
    fn symbol_tables_index_each_proto_without_reusing_local_symbol_ids() {
        let mut tables = SymbolTables::new();
        let mut parent = SymbolTable::new(ProtoId(0));
        let parent_symbol = parent.define_stripped_slot_web(Slot(0), 0..1);
        let mut child = SymbolTable::new(ProtoId(1));
        let child_symbol = child.define_stripped_slot_web(Slot(0), 0..1);

        tables.insert(parent);
        tables.insert(child);

        assert_eq!(
            tables.display_name(ProtoId(0), parent_symbol),
            Some("r0".to_string())
        );
        assert_eq!(
            tables.display_name(ProtoId(1), child_symbol),
            Some("r0".to_string())
        );
        assert_eq!(parent_symbol, child_symbol);
    }

    #[test]
    fn symbol_names_can_be_renamed_after_capture_analysis() {
        let mut table = SymbolTable::new(ProtoId(0));
        let symbol = table.define_stripped_slot_web(Slot(2), 0..10);

        assert!(table.rename_symbol(symbol, "r2_local"));
        assert_eq!(table.name(symbol), Some("r2_local"));
    }
}
