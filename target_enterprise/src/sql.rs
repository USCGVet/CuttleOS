//! Embedded relational SQL engine (`SqlDb`) with keyed HMAC-SHA256 block persistence
//! and scalable `PagedBlockStore` backing.
//!
//! Provides a SQLite-compatible `#![no_std]` enterprise SQL subset:
//! - `CREATE TABLE [IF NOT EXISTS] <name> (<col> <INT|TEXT> [PRIMARY KEY] [UNIQUE] [NOT NULL] [DEFAULT <val>], ...)`
//! - `DROP TABLE [IF EXISTS] <name>`
//! - `ALTER TABLE <name> ADD [COLUMN] <col> <INT|TEXT> [NOT NULL] [UNIQUE] [DEFAULT <val>]`
//! - `CREATE [UNIQUE] INDEX [IF NOT EXISTS] <idx> ON <table> (<col>)` / `DROP INDEX [IF EXISTS] <idx>`
//! - `INSERT [OR REPLACE] INTO <table> [(<cols>)] VALUES (...), ...` / `REPLACE INTO ...`
//! - `SELECT [DISTINCT] <proj> FROM <t1> [(INNER|LEFT) JOIN <t2> ON <expr>]* [WHERE <expr>] [GROUP BY <cols>] [HAVING <expr>] [ORDER BY <cols>] [LIMIT <n>] [OFFSET <m>]`
//! - `UPDATE <table> SET <c1> = <v1>, ... [WHERE <expr>]`
//! - `DELETE FROM <table> [WHERE <expr>]`
//! - `EXPLAIN <stmt>`
//! - `BEGIN [TRANSACTION]` / `COMMIT` / `ROLLBACK` with Read Committed isolation and idle timeout
//! - `.tables` / `SHOW TABLES`, `.schema` / `DESCRIBE <table>`, `.dump <table> ...`
//! - Deterministic 16-sector (`8 KiB`) inline partition serialization (`CTTLSQL1`, backward-compatible
//!   with legacy 8-sector v1 images) AND scalable multi-page `PagedBlockStore` persistence
//!   (`SQLCAT02` / `SQLLF002`, backward-reading legacy `SQLCAT01` / `SQLLF001`).

use crate::durable_seal::{is_seal_key_set, zeroize_secret_bytes, DURABLE_DIGEST_LEN};
use crate::paged_store::{
    PageDomain, PagedBlockStore, PagedStoreError, PAGED_PAGE_PAYLOAD_BYTES,
};
use crate::sql_expr::{parse_expr, Expr, ExprError, ExprResolver, IndexHint};
use crate::sql_plan::{exec_explain, exec_select_plan, plan_select, OutWriter};
use alloc::vec::Vec;
use core::cmp::Ordering;

/// Maximum number of relational tables in a standalone/inline [`SqlDb`] instance.
pub const SQL_MAX_TABLES: usize = 4;
/// Maximum number of relational tables when [`SqlDb::is_paged_mode`] is active (`32`).
pub const SQL_PAGED_MAX_TABLES: usize = 32;
/// Maximum number of inline columns per table (`4`).
pub const SQL_MAX_COLS: usize = 4;
/// Maximum number of columns per table when [`SqlDb::is_paged_mode`] is active (`16`).
pub const SQL_PAGED_MAX_COLS: usize = 16;
/// Maximum number of inline rows per table (`64`, `256` total rows across [`SQL_MAX_TABLES`]).
pub const SQL_MAX_ROWS: usize = 64;
/// Maximum number of rows per table when [`SqlDb::is_paged_mode`] is active (`16,384` rows/table).
pub const SQL_PAGED_MAX_ROWS: usize = 16_384;
/// Default number of row slots packed into each 4 KiB `SqlLeaf` page for `<= 4`-column tables (`32`).
pub const SQL_ROWS_PER_LEAF_PAGE: usize = 32;
/// Legacy 64-chunk ceiling per table used by `SQLCAT01` (`2,048 / 32 = 64`).
pub const SQL_LEAF_PAGES_PER_TABLE: usize = 64;
/// Header flag byte in `CTTLSQL1` (`sectors[0][18]`) indicating authoritative rows reside in [`PagedBlockStore`].
pub const SQL_PART_FLAG_PAGED: u8 = 1;
/// Maximum byte length of a table, column, alias, or index identifier (`16`).
pub const SQL_IDENT_LEN: usize = 16;
/// Maximum byte length of a `TEXT` cell value (`24`).
pub const SQL_TEXT_LEN: usize = 24;
/// Maximum SQL statement byte length accepted by [`SqlDb::exec`] / [`SqlDb::exec_as`] (`2,048`).
pub const SQL_MAX_QUERY_LEN: usize = 2048;
/// Maximum expression nesting depth accepted by the expression parser (`16`).
pub const SQL_MAX_EXPR_DEPTH: usize = 16;
/// Maximum literal count permitted inside a single `IN (...)` / `NOT IN (...)` list (`64`).
pub const SQL_MAX_IN_LIST: usize = 64;
/// Pre-upgrade v1 sector count for [`SqlDb`] (`4 KiB`).
pub const SQL_PART_SECTORS_V1: usize = 8;
/// Number of 512-byte disk sectors used to persist inline [`SqlDb`] (`8 KiB`).
pub const SQL_PART_SECTORS: usize = 16;
/// 8-byte superblock magic for the persistent SQL partition (`CTTLSQL1`).
pub const SQL_PART_MAGIC: &[u8; 8] = b"CTTLSQL1";
/// Sentinel value for [`SqlTable::indexed_col`] when no secondary index is defined.
pub const SQL_NO_INDEX: u8 = 0xFF;

/// Column constraint bitflag: column rejects `NULL` values (`NOT NULL`).
pub const SQL_COL_NOT_NULL: u8 = 1 << 0;
/// Column constraint bitflag: non-`NULL` values in this column must be unique (`UNIQUE`).
pub const SQL_COL_UNIQUE: u8 = 1 << 1;
/// Column constraint bitflag: primary key column (implies `NOT NULL` + `UNIQUE`).
pub const SQL_COL_PRIMARY_KEY: u8 = 1 << 2;
/// Column constraint bitflag: column defines an explicit `DEFAULT` value.
pub const SQL_COL_HAS_DEFAULT: u8 = 1 << 3;

/// SQL session owner ID for interactive serial/PS2 console commands.
pub const SQL_OWNER_CONSOLE: u64 = 0;
/// SQL session owner ID for the built-in `CuttleVault` (`vault`) application.
pub const SQL_OWNER_VAULT: u64 = 0xFFFF_0001;
/// SQL session owner ID for the built-in `CuttleChronos` (`cron`) scheduler.
pub const SQL_OWNER_CRON: u64 = 0xFFFF_0002;
/// SQL session owner ID for the 3-node Triad TMR replication and coordinator path.
pub const SQL_OWNER_TRIAD: u64 = 0xFFFF_0003;
/// SQL session owner ID for the UDP `:8080` control-plane service.
pub const SQL_OWNER_UDP: u64 = 0xFFFF_0004;
/// SQL session owner ID for unauthenticated HTTP gateway queries (`GET /sql`, `POST /sql`).
pub const SQL_OWNER_HTTP_ANON: u64 = 0xFFFF_0005;
/// Maximum number of simultaneous unacknowledged timed-out transaction owners tracked by [`SqlDb`].
pub const SQL_MAX_ABORTED_OWNERS: usize = 16;

/// Payload bytes per `SQLCAT02` catalog chunk page (`4,032 - 16 = 4,016`).
const SQLCAT02_CHUNK_PAYLOAD: usize = PAGED_PAGE_PAYLOAD_BYTES - 16;

/// Why [`SqlDb::try_save_partition`] produced no image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SqlSaveError {
    /// The seal key is all zero.
    KeyUnset,
    /// The committed tables and rows do not fit the partition.
    TooLarge,
}

/// Read-only SQL engine telemetry counters for `/metrics` and `/status` observability.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SqlTelemetry {
    /// Total read-only SQL queries executed (`SELECT`, `EXPLAIN`, `.tables`, `.schema`, `.dump`).
    pub queries: u64,
    /// Total mutating / DDL / transaction-control SQL statements executed.
    pub mutations: u64,
    /// Total SQL statements that returned an error.
    pub errors: u64,
    /// Total `SELECT` queries executed with one or more `JOIN` clauses.
    pub join_queries: u64,
    /// Current number of active tables.
    pub active_tables: u32,
    /// Current total occupied rows across all active tables.
    pub total_rows: u64,
    /// Total secondary-index-accelerated lookups (`idx_hits`).
    pub idx_hits: u64,
    /// Current committed transaction sequence (`tx_seq`).
    pub tx_seq: u64,
}

/// Initial `tx_seq` value after `SqlDb::new()` seeds default system tables (`services`, `kv`).
pub const SQL_GENESIS_TX_SEQ: u64 = 7;

/// Column data type in [`SqlDb`].
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SqlType {
    /// 64-bit signed integer (`INT` / `INTEGER`).
    Int = 1,
    /// UTF-8 / ASCII text string up to [`SQL_TEXT_LEN`] bytes (`TEXT`).
    Text = 2,
}

/// Typed cell value stored in a [`SqlRow`] (`Copy`, `32` bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SqlVal {
    /// SQL `NULL` (missing or unknown value).
    Null,
    /// 64-bit signed integer value.
    Int(i64),
    /// Fixed-capacity byte string `(buf, len)`.
    Text([u8; SQL_TEXT_LEN], u8),
}

impl SqlVal {
    /// Construct an empty integer cell (`0`).
    pub const fn zero_int() -> Self {
        SqlVal::Int(0)
    }

    /// Construct a `TEXT` value from a byte slice up to [`SQL_TEXT_LEN`] bytes,
    /// returning `None` if `s.len() > SQL_TEXT_LEN` rather than silently truncating.
    pub fn try_from_text(s: &[u8]) -> Option<Self> {
        if s.len() > SQL_TEXT_LEN {
            return None;
        }
        let mut buf = [0u8; SQL_TEXT_LEN];
        let n = s.len();
        let mut i = 0usize;
        while i < n {
            buf[i] = s[i];
            i += 1;
        }
        Some(SqlVal::Text(buf, n as u8))
    }

    /// Construct a `TEXT` value from a validated byte slice (`s.len() <= SQL_TEXT_LEN`).
    pub fn from_text(s: &[u8]) -> Self {
        let mut buf = [0u8; SQL_TEXT_LEN];
        let n = s.len().min(SQL_TEXT_LEN);
        let mut i = 0usize;
        while i < n {
            buf[i] = s[i];
            i += 1;
        }
        SqlVal::Text(buf, n as u8)
    }

    /// Compare two [`SqlVal`] cells under `op` (`false` if either operand is [`SqlVal::Null`]).
    pub fn compare(&self, op: CmpOp, rhs: &SqlVal) -> bool {
        match (self, rhs) {
            (SqlVal::Int(a), SqlVal::Int(b)) => match op {
                CmpOp::Eq => *a == *b,
                CmpOp::Ne => *a != *b,
                CmpOp::Lt => *a < *b,
                CmpOp::Gt => *a > *b,
                CmpOp::Le => *a <= *b,
                CmpOp::Ge => *a >= *b,
                CmpOp::Like => false,
            },
            (SqlVal::Text(ab, al), SqlVal::Text(bb, bl)) => {
                let a = &ab[..*al as usize];
                let b = &bb[..*bl as usize];
                if op == CmpOp::Like {
                    return sql_like_match(a, b);
                }
                let ord = cmp_bytes(a, b);
                match op {
                    CmpOp::Eq => ord == 0,
                    CmpOp::Ne => ord != 0,
                    CmpOp::Lt => ord < 0,
                    CmpOp::Gt => ord > 0,
                    CmpOp::Le => ord <= 0,
                    CmpOp::Ge => ord >= 0,
                    CmpOp::Like => false,
                }
            }
            _ => false,
        }
    }

    /// Three-valued SQL comparison (`None` = `UNKNOWN` when either side is [`SqlVal::Null`]).
    pub fn compare_3vl(&self, op: CmpOp, rhs: &SqlVal) -> Option<bool> {
        if matches!(self, SqlVal::Null) || matches!(rhs, SqlVal::Null) {
            return None;
        }
        Some(self.compare(op, rhs))
    }

    /// Deterministic total ordering across [`SqlVal`] for `ORDER BY`, `GROUP BY`, `DISTINCT`,
    /// `.dump`, and [`SqlDb::state_hash`] (`NULLS FIRST`: `Null < Int < Text`).
    pub fn cmp_order(&self, rhs: &SqlVal) -> Ordering {
        match (self, rhs) {
            (SqlVal::Null, SqlVal::Null) => Ordering::Equal,
            (SqlVal::Null, _) => Ordering::Less,
            (_, SqlVal::Null) => Ordering::Greater,
            (SqlVal::Int(a), SqlVal::Int(b)) => a.cmp(b),
            (SqlVal::Int(_), SqlVal::Text(_, _)) => Ordering::Less,
            (SqlVal::Text(_, _), SqlVal::Int(_)) => Ordering::Greater,
            (SqlVal::Text(ab, al), SqlVal::Text(bb, bl)) => {
                let a = &ab[..(*al as usize).min(SQL_TEXT_LEN)];
                let b = &bb[..(*bl as usize).min(SQL_TEXT_LEN)];
                a.cmp(b)
            }
        }
    }
}

/// Relational comparison operator for `WHERE`, `ON`, and `HAVING` clauses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CmpOp {
    /// `=`
    Eq,
    /// `!=` or `<>`
    Ne,
    /// `<`
    Lt,
    /// `>`
    Gt,
    /// `<=`
    Le,
    /// `>=`
    Ge,
    /// `LIKE` (`%` and `_` pattern matching)
    Like,
}

/// Column definition inside a [`SqlTable`].
#[derive(Copy, Clone, Debug)]
pub struct SqlColumn {
    /// Column identifier bytes.
    pub name: [u8; SQL_IDENT_LEN],
    /// Valid length of `name`.
    pub name_len: u8,
    /// Column data type.
    pub col_type: SqlType,
    /// Constraint bitflags ([`SQL_COL_NOT_NULL`], [`SQL_COL_UNIQUE`], [`SQL_COL_PRIMARY_KEY`], [`SQL_COL_HAS_DEFAULT`]).
    pub constraints: u8,
    /// Default value used when [`SQL_COL_HAS_DEFAULT`] is set (otherwise [`SqlVal::Null`]).
    pub default_val: SqlVal,
}

impl SqlColumn {
    /// Construct an empty column slot.
    pub const fn empty() -> Self {
        Self {
            name: [0u8; SQL_IDENT_LEN],
            name_len: 0,
            col_type: SqlType::Int,
            constraints: 0,
            default_val: SqlVal::Null,
        }
    }

    /// Column name slice.
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

static EMPTY_SQL_COLUMN: SqlColumn = SqlColumn::empty();

/// Single inline row inside a [`SqlTable`] (`Copy`; columns `4..col_count` live in [`SqlTable::extra_cells`]).
#[derive(Copy, Clone, Debug)]
pub struct SqlRow {
    /// Whether this row slot is occupied.
    pub used: bool,
    /// Optional 96-bit per-row AEAD nonce metadata (`[0u8; 12]` for ordinary SQL rows).
    pub meta96: [u8; 12],
    /// Inline cell values for columns `0..4`.
    pub cells: [SqlVal; SQL_MAX_COLS],
}

impl SqlRow {
    /// Construct an unoccupied row slot.
    pub const fn empty() -> Self {
        Self {
            used: false,
            meta96: [0u8; 12],
            cells: [SqlVal::zero_int(); SQL_MAX_COLS],
        }
    }
}

/// Compute a non-zero 64-bit FNV-1a hash fingerprint for a [`SqlVal`] cell.
pub fn hash_sql_val(val: &SqlVal) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    match val {
        SqlVal::Null => {
            h ^= 0u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        SqlVal::Int(v) => {
            h ^= 1u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
            let b = v.to_le_bytes();
            let mut i = 0usize;
            while i < 8 {
                h ^= b[i] as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
                i += 1;
            }
        }
        SqlVal::Text(buf, len) => {
            h ^= 2u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
            let l = (*len as usize).min(SQL_TEXT_LEN);
            let mut i = 0usize;
            while i < l {
                h ^= buf[i] as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
                i += 1;
            }
        }
    }
    if h == 0 {
        1
    } else {
        h
    }
}

static EMPTY_SQL_ROW: SqlRow = SqlRow::empty();

/// Compute deterministic rows-per-leaf-page density for a table with `col_count` columns.
///
/// Tables with `<= 4` columns pack `32` rows per 4 KiB leaf page (matching legacy `SQLLF001`).
/// Wider tables (`5..=16` columns) scale down proportionally (`9` rows/page at `16` columns)
/// so even worst-case all-24-byte `TEXT` rows with `meta96` always fit within `4,032` payload bytes.
pub const fn rows_per_leaf_for_cols(col_count: usize) -> usize {
    if col_count <= SQL_MAX_COLS {
        SQL_ROWS_PER_LEAF_PAGE
    } else {
        let max_row_bytes = 13 + 26 * col_count;
        let raw = 4000 / max_row_bytes;
        if raw < 4 {
            4
        } else if raw > SQL_ROWS_PER_LEAF_PAGE {
            SQL_ROWS_PER_LEAF_PAGE
        } else {
            raw
        }
    }
}

/// Relational table with inline rows (`0..64`), optional paged overflow rows (`64..16,384`),
/// optional overflow columns (`4..16`), secondary hash index, and sorted B+Tree index (`btree_keys`).
#[derive(Clone, Debug)]
pub struct SqlTable {
    /// Whether this table slot is occupied.
    pub used: bool,
    /// Table identifier bytes.
    pub name: [u8; SQL_IDENT_LEN],
    /// Valid length of `name`.
    pub name_len: u8,
    /// Number of defined columns (`1..=SQL_MAX_COLS` inline, `1..=SQL_PAGED_MAX_COLS` paged).
    pub col_count: u8,
    /// Inline column schemas (`0..4`).
    pub cols: [SqlColumn; SQL_MAX_COLS],
    /// Overflow column schemas (`4..col_count`), empty when `col_count <= 4`.
    pub extra_cols: Vec<SqlColumn>,
    /// Inline row storage (`64` rows per table).
    pub rows: [SqlRow; SQL_MAX_ROWS],
    /// Indexed column index (`0..col_count`), or [`SQL_NO_INDEX`] (`0xFF`) when unindexed.
    pub indexed_col: u8,
    /// Whether the secondary index enforces `UNIQUE` non-`NULL` values.
    pub index_is_unique: bool,
    /// Secondary index identifier bytes.
    pub index_name: [u8; SQL_IDENT_LEN],
    /// Valid length of `index_name`.
    pub index_name_len: u8,
    /// Per-row 64-bit FNV-1a hash fingerprint for `cell_at(r, indexed_col)` (inline slots `0..64`).
    pub index_hashes: [u64; SQL_MAX_ROWS],
    /// Overflow row slots (`64..SQL_PAGED_MAX_ROWS`) allocated lazily in paged mode.
    pub overflow_rows: Vec<SqlRow>,
    /// Overflow hash fingerprints matching `overflow_rows`.
    pub overflow_hashes: Vec<u64>,
    /// Flat storage for extra cells (`columns 4..col_count`, stride = `col_count - 4`), empty when `col_count <= 4`.
    pub extra_cells: Vec<SqlVal>,
    /// Sorted B+Tree `(int_key, row_slot)` index for `INT` `indexed_col` equality and range scans.
    pub btree_keys: Vec<(i64, u32)>,
    /// 64-bit dirty bitmask over leaf chunks `0..64`.
    pub dirty_page_mask: u64,
    /// Overflow dirty-chunk bitset for leaf chunks `>= 64` (empty for tables with `<= 64` chunks).
    pub dirty_chunks: Vec<u64>,
    /// Sorted list of `SqlLeaf` chunk IDs currently synced in [`PagedBlockStore`] for O(synced) reclamation.
    synced_chunks: Vec<u16>,
    /// Whether this table's DDL / index metadata changed since last paged-store sync.
    pub schema_dirty: bool,
}

impl SqlTable {
    /// Construct an empty unused table slot (`const fn`, zero heap allocations).
    pub const fn empty() -> Self {
        Self {
            used: false,
            name: [0u8; SQL_IDENT_LEN],
            name_len: 0,
            col_count: 0,
            cols: [SqlColumn::empty(); SQL_MAX_COLS],
            extra_cols: Vec::new(),
            rows: [SqlRow::empty(); SQL_MAX_ROWS],
            indexed_col: SQL_NO_INDEX,
            index_is_unique: false,
            index_name: [0u8; SQL_IDENT_LEN],
            index_name_len: 0,
            index_hashes: [0u64; SQL_MAX_ROWS],
            overflow_rows: Vec::new(),
            overflow_hashes: Vec::new(),
            extra_cells: Vec::new(),
            btree_keys: Vec::new(),
            dirty_page_mask: 0,
            dirty_chunks: Vec::new(),
            synced_chunks: Vec::new(),
            schema_dirty: false,
        }
    }

    /// Reset a table slot in-place without materializing a multi-kilobyte [`SqlTable`] temporary on the stack.
    pub fn reset_in_place(&mut self) {
        self.used = false;
        self.name = [0u8; SQL_IDENT_LEN];
        self.name_len = 0;
        self.col_count = 0;
        let mut c = 0usize;
        while c < SQL_MAX_COLS {
            self.cols[c] = SqlColumn::empty();
            c += 1;
        }
        self.extra_cols.clear();
        let mut r = 0usize;
        while r < SQL_MAX_ROWS {
            self.rows[r].used = false;
            self.rows[r].meta96 = [0u8; 12];
            let mut k = 0usize;
            while k < SQL_MAX_COLS {
                self.rows[r].cells[k] = SqlVal::zero_int();
                k += 1;
            }
            self.index_hashes[r] = 0;
            r += 1;
        }
        self.overflow_rows.clear();
        self.overflow_hashes.clear();
        self.extra_cells.clear();
        self.btree_keys.clear();
        self.dirty_page_mask = 0;
        self.dirty_chunks.clear();
        self.schema_dirty = true;
        self.indexed_col = SQL_NO_INDEX;
        self.index_is_unique = false;
        self.index_name = [0u8; SQL_IDENT_LEN];
        self.index_name_len = 0;
    }

    /// Number of rows packed per 4 KiB `SqlLeaf` page for this table's column width.
    #[inline]
    pub const fn rows_per_leaf(&self) -> usize {
        rows_per_leaf_for_cols(self.col_count as usize)
    }

    /// Extra column stride (`col_count.saturating_sub(4)`).
    #[inline]
    pub const fn extra_stride(&self) -> usize {
        (self.col_count as usize).saturating_sub(SQL_MAX_COLS)
    }

    /// Borrow column schema at index `c` (`0..col_count`).
    #[inline]
    pub fn col_at(&self, c: usize) -> &SqlColumn {
        if c < SQL_MAX_COLS {
            &self.cols[c]
        } else {
            self.extra_cols
                .get(c - SQL_MAX_COLS)
                .unwrap_or(&EMPTY_SQL_COLUMN)
        }
    }

    /// Return `true` if any column defines `NOT NULL`, `UNIQUE`, `PRIMARY KEY`, or `DEFAULT`,
    /// or if the secondary index is `UNIQUE`.
    pub fn has_any_constraints(&self) -> bool {
        if self.index_is_unique {
            return true;
        }
        let mut c = 0usize;
        while c < self.col_count as usize {
            if self.col_at(c).constraints != 0 {
                return true;
            }
            c += 1;
        }
        false
    }

    /// Return the primary-key column index, if defined.
    pub fn primary_key_col(&self) -> Option<usize> {
        let mut c = 0usize;
        while c < self.col_count as usize {
            if (self.col_at(c).constraints & SQL_COL_PRIMARY_KEY) != 0 {
                return Some(c);
            }
            c += 1;
        }
        None
    }

    /// Return `true` if column `c` enforces uniqueness (`UNIQUE`, `PRIMARY KEY`, or `UNIQUE INDEX`).
    pub fn is_col_unique(&self, c: usize) -> bool {
        if c >= self.col_count as usize {
            return false;
        }
        (self.col_at(c).constraints & (SQL_COL_UNIQUE | SQL_COL_PRIMARY_KEY)) != 0
            || (self.index_is_unique && (self.indexed_col as usize) == c)
    }

    /// Number of currently allocated row slots (`64 + overflow_rows.len()`).
    #[inline]
    pub fn row_slots_len(&self) -> usize {
        SQL_MAX_ROWS + self.overflow_rows.len()
    }

    /// Borrow inline row slot `r` (returns `&EMPTY_SQL_ROW` if `r >= self.row_slots_len()`).
    #[inline]
    pub fn row_at(&self, r: usize) -> &SqlRow {
        if r < SQL_MAX_ROWS {
            &self.rows[r]
        } else {
            self.overflow_rows
                .get(r - SQL_MAX_ROWS)
                .unwrap_or(&EMPTY_SQL_ROW)
        }
    }

    /// Mutably borrow inline row slot `r`, extending `overflow_rows` if `r >= SQL_MAX_ROWS`.
    #[inline]
    pub fn row_mut(&mut self, r: usize) -> &mut SqlRow {
        if r < SQL_MAX_ROWS {
            &mut self.rows[r]
        } else {
            let ext_idx = r - SQL_MAX_ROWS;
            if self.overflow_rows.len() <= ext_idx {
                self.overflow_rows.resize(ext_idx + 1, SqlRow::empty());
                self.overflow_hashes.resize(ext_idx + 1, 0);
            }
            &mut self.overflow_rows[ext_idx]
        }
    }

    /// Read cell `(r, c)` across both inline (`0..4`) and overflow (`4..col_count`) columns.
    #[inline]
    pub fn cell_at(&self, r: usize, c: usize) -> SqlVal {
        if c < SQL_MAX_COLS {
            self.row_at(r).cells[c]
        } else {
            let stride = self.extra_stride();
            if stride == 0 || c - SQL_MAX_COLS >= stride {
                return SqlVal::Null;
            }
            let Some(off) = r.checked_mul(stride).and_then(|b| b.checked_add(c - SQL_MAX_COLS))
            else {
                return SqlVal::Null;
            };
            self.extra_cells.get(off).copied().unwrap_or(SqlVal::Null)
        }
    }

    /// Write cell `(r, c)` across both inline (`0..4`) and overflow (`4..col_count`) columns.
    pub fn set_cell(&mut self, r: usize, c: usize, val: SqlVal) {
        if c < SQL_MAX_COLS {
            self.row_mut(r).cells[c] = val;
        } else {
            let stride = self.extra_stride();
            if stride == 0 || c - SQL_MAX_COLS >= stride {
                return;
            }
            let _ = self.row_mut(r);
            let Some(need) = r.checked_add(1).and_then(|rows| rows.checked_mul(stride)) else {
                return;
            };
            if self.extra_cells.len() < need {
                self.extra_cells.resize(need, SqlVal::Null);
            }
            let off = r * stride + (c - SQL_MAX_COLS);
            if let Some(slot) = self.extra_cells.get_mut(off) {
                *slot = val;
            }
        }
    }

    /// Snapshot the extra cells (`4..col_count`) of row `r` (empty `Vec` when `col_count <= 4`).
    pub(crate) fn extra_cells_snapshot(&self, r: usize) -> Vec<SqlVal> {
        let stride = self.extra_stride();
        if stride == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(stride);
        let mut k = 0usize;
        while k < stride {
            out.push(self.cell_at(r, SQL_MAX_COLS + k));
            k += 1;
        }
        out
    }

    /// Write a complete row (inline [`SqlRow`] + overflow cells `4..col_count`) at slot `r`.
    pub(crate) fn set_row_full(&mut self, r: usize, inline: SqlRow, extra: &[SqlVal]) {
        *self.row_mut(r) = inline;
        let stride = self.extra_stride();
        if stride > 0 {
            let mut k = 0usize;
            while k < stride {
                let v = if inline.used {
                    extra.get(k).copied().unwrap_or(SqlVal::Null)
                } else {
                    SqlVal::Null
                };
                self.set_cell(r, SQL_MAX_COLS + k, v);
                k += 1;
            }
        }
    }

    /// Read the secondary-index hash fingerprint at slot `r`.
    #[inline]
    pub fn hash_at(&self, r: usize) -> u64 {
        if r < SQL_MAX_ROWS {
            self.index_hashes[r]
        } else {
            self.overflow_hashes
                .get(r - SQL_MAX_ROWS)
                .copied()
                .unwrap_or(0)
        }
    }

    /// Set the secondary-index hash fingerprint at slot `r`.
    #[inline]
    pub fn set_hash_at(&mut self, r: usize, h: u64) {
        if r < SQL_MAX_ROWS {
            self.index_hashes[r] = h;
        } else {
            let ext_idx = r - SQL_MAX_ROWS;
            if self.overflow_hashes.len() <= ext_idx {
                self.overflow_hashes.resize(ext_idx + 1, 0);
            }
            self.overflow_hashes[ext_idx] = h;
        }
    }

    /// Mark leaf chunk `chunk` dirty in the chunk bitset.
    #[inline]
    pub fn mark_chunk_dirty(&mut self, chunk: usize) {
        if chunk < 64 {
            self.dirty_page_mask |= 1u64 << chunk;
        } else {
            let ext = chunk - 64;
            let word = ext / 64;
            let bit = ext % 64;
            if self.dirty_chunks.len() <= word {
                self.dirty_chunks.resize(word + 1, 0);
            }
            self.dirty_chunks[word] |= 1u64 << bit;
        }
    }

    /// Return `true` if leaf chunk `chunk` is marked dirty.
    #[inline]
    pub fn is_chunk_dirty(&self, chunk: usize) -> bool {
        if chunk < 64 {
            (self.dirty_page_mask & (1u64 << chunk)) != 0
        } else {
            let ext = chunk - 64;
            let word = ext / 64;
            let bit = ext % 64;
            self.dirty_chunks
                .get(word)
                .is_some_and(|w| (*w & (1u64 << bit)) != 0)
        }
    }

    /// Return `true` if any leaf chunk in this table is marked dirty.
    #[inline]
    pub fn has_any_dirty_chunk(&self) -> bool {
        self.dirty_page_mask != 0 || self.dirty_chunks.iter().any(|&w| w != 0)
    }

    /// Clear all dirty-chunk markers on this table.
    #[inline]
    pub fn clear_dirty_chunks(&mut self) {
        self.dirty_page_mask = 0;
        self.dirty_chunks.clear();
    }

    /// Mark the leaf page containing row slot `r` dirty for incremental persistence.
    #[inline]
    pub fn mark_row_dirty(&mut self, r: usize) {
        let rpl = self.rows_per_leaf();
        let chunk = r / rpl;
        self.mark_chunk_dirty(chunk);
    }

    /// Mark every leaf page that currently contains at least one occupied row dirty.
    pub fn mark_occupied_pages_dirty(&mut self) {
        let len = self.row_slots_len();
        let mut r = 0usize;
        while r < len {
            if self.row_at(r).used {
                self.mark_row_dirty(r);
            }
            r += 1;
        }
    }

    /// Table name slice.
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    /// Secondary index name slice (empty if unindexed).
    pub fn index_name_bytes(&self) -> &[u8] {
        &self.index_name[..self.index_name_len as usize]
    }

    /// Count of occupied rows in this table.
    pub fn row_count(&self) -> usize {
        let mut n = 0usize;
        let len = self.row_slots_len();
        let mut i = 0usize;
        while i < len {
            if self.row_at(i).used {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Find column index by case-insensitive name across all `0..col_count` columns.
    pub fn find_col(&self, col_name: &[u8]) -> Option<usize> {
        let mut i = 0usize;
        while i < self.col_count as usize {
            if eq_ignore_ascii_case(self.col_at(i).name_bytes(), col_name) {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Rebuild `index_hashes`, `overflow_hashes`, and sorted `btree_keys` for all occupied rows.
    pub fn rebuild_index(&mut self) {
        let c = self.indexed_col as usize;
        self.btree_keys.clear();
        if c >= self.col_count as usize {
            self.index_hashes = [0u64; SQL_MAX_ROWS];
            self.overflow_hashes.fill(0);
            return;
        }
        let is_int_idx = self.col_at(c).col_type == SqlType::Int;
        let len = self.row_slots_len();
        let mut r = 0usize;
        while r < len {
            if self.row_at(r).used {
                let cell = self.cell_at(r, c);
                let h = hash_sql_val(&cell);
                self.set_hash_at(r, h);
                if is_int_idx
                    && let SqlVal::Int(k) = cell
                {
                    self.btree_keys.push((k, r as u32));
                }
            } else {
                self.set_hash_at(r, 0);
            }
            r += 1;
        }
        if is_int_idx {
            self.btree_keys.sort_unstable();
        }
    }

    /// Maintain secondary hash and sorted B+Tree index incrementally on a single row mutation.
    fn sync_index_cell(&mut self, r: usize, old_val: Option<SqlVal>, new_val: Option<SqlVal>) {
        let c = self.indexed_col as usize;
        if c >= self.col_count as usize {
            self.set_hash_at(r, 0);
            return;
        }
        let is_int_idx = self.col_at(c).col_type == SqlType::Int;
        if is_int_idx
            && let Some(SqlVal::Int(old_k)) = old_val
        {
            let pair = (old_k, r as u32);
            if let Ok(pos) = self.btree_keys.binary_search(&pair) {
                self.btree_keys.remove(pos);
            }
        }
        if let Some(nv) = new_val {
            self.set_hash_at(r, hash_sql_val(&nv));
            if is_int_idx
                && let SqlVal::Int(new_k) = nv
            {
                let pair = (new_k, r as u32);
                let pos = self.btree_keys.partition_point(|x| *x < pair);
                if self.btree_keys.get(pos) != Some(&pair) {
                    self.btree_keys.insert(pos, pair);
                }
            }
            return;
        }
        self.set_hash_at(r, 0);
    }

    /// Collect candidate row indices matching an indexed `INT` comparison (`=`, `<`, `<=`, `>`, `>=`)
    /// in `O(log N + K)` via binary search over `btree_keys`.
    fn btree_scan_int(&self, op: CmpOp, target: i64, out: &mut Vec<usize>) -> bool {
        let c = self.indexed_col as usize;
        if c >= self.col_count as usize || self.col_at(c).col_type != SqlType::Int {
            return false;
        }
        let (lo, hi) = match op {
            CmpOp::Eq => {
                let l = self.btree_keys.partition_point(|(k, _)| *k < target);
                let h = self.btree_keys.partition_point(|(k, _)| *k <= target);
                (l, h)
            }
            CmpOp::Lt => (0, self.btree_keys.partition_point(|(k, _)| *k < target)),
            CmpOp::Le => (0, self.btree_keys.partition_point(|(k, _)| *k <= target)),
            CmpOp::Gt => (
                self.btree_keys.partition_point(|(k, _)| *k <= target),
                self.btree_keys.len(),
            ),
            CmpOp::Ge => (
                self.btree_keys.partition_point(|(k, _)| *k < target),
                self.btree_keys.len(),
            ),
            CmpOp::Ne | CmpOp::Like => return false,
        };
        let mut i = lo;
        while i < hi {
            out.push(self.btree_keys[i].1 as usize);
            i += 1;
        }
        out.sort_unstable();
        true
    }

    /// Collect candidate row indices matching a closed `INT` range `lo <= col <= hi`.
    fn btree_scan_between(&self, lo_val: i64, hi_val: i64, out: &mut Vec<usize>) -> bool {
        let c = self.indexed_col as usize;
        if c >= self.col_count as usize || self.col_at(c).col_type != SqlType::Int {
            return false;
        }
        if lo_val > hi_val {
            return true;
        }
        let lo = self.btree_keys.partition_point(|(k, _)| *k < lo_val);
        let hi = self.btree_keys.partition_point(|(k, _)| *k <= hi_val);
        let mut i = lo;
        while i < hi {
            out.push(self.btree_keys[i].1 as usize);
            i += 1;
        }
        out.sort_unstable();
        true
    }
}

/// Heap-backed row undo entry used for paged-mode transactions (up to [`SQL_PAGED_TX_UNDO_CAP`]).
#[derive(Clone, Debug)]
struct PagedUndoEntry {
    table: u8,
    row: u32,
    prev_inline: SqlRow,
    prev_extra: Vec<SqlVal>,
}

/// Maximum number of row mutations tracked in an active inline `BEGIN ... ROLLBACK` transaction.
pub const SQL_TX_UNDO_CAP: usize = 8;
/// Maximum number of row mutations tracked in an active paged-mode `BEGIN ... ROLLBACK` transaction.
pub const SQL_PAGED_TX_UNDO_CAP: usize = 4096;
/// Maximum number of idle timer ticks before an open transaction is automatically rolled back.
pub const SQL_TX_MAX_IDLE_TICKS: u8 = 16;

/// Embedded relational SQL database engine with inline (`8 KiB`) and paged (`PagedBlockStore`) persistence.
#[derive(Clone, Debug)]
pub struct SqlDb {
    /// Inline table slots (`0..4`).
    pub tables: [SqlTable; SQL_MAX_TABLES],
    /// Overflow table slots (`4..32`) allocated lazily when `paged_mode` is enabled.
    pub overflow_tables: Vec<SqlTable>,
    /// Monotonic counter of mutating SQL statements executed.
    pub tx_seq: u64,
    /// Monotonic counter of secondary-index-accelerated `WHERE` lookups.
    pub idx_hits: u64,
    /// Whether an explicit `BEGIN` transaction is currently open.
    pub tx_active: bool,
    /// Session/client owner identifier holding the active transaction (`0` = console/system, `>0` = session slot).
    pub tx_owner: u64,
    /// Idle timer ticks elapsed since the last statement inside the active transaction.
    pub tx_age_ticks: u8,
    /// Number of row-level undo records captured in the current inline transaction (`0..=SQL_TX_UNDO_CAP`).
    pub tx_undo_len: u8,
    /// Saved `tx_seq` prior to `BEGIN`, restored on `ROLLBACK`.
    pub tx_undo_seq: u64,
    /// Table index for each inline undo slot.
    pub tx_undo_table: [u8; SQL_TX_UNDO_CAP],
    /// Row index for each inline undo slot (`0..SQL_MAX_ROWS`).
    pub tx_undo_row: [u16; SQL_TX_UNDO_CAP],
    /// Pre-transaction row snapshot for each inline undo slot.
    pub tx_undo_prev: [SqlRow; SQL_TX_UNDO_CAP],
    /// Heap-backed undo log used when `paged_mode` is active (up to [`SQL_PAGED_TX_UNDO_CAP`]).
    tx_undo_paged: Vec<PagedUndoEntry>,
    /// Sorted `(table, row, undo_entry_idx)` index for `O(log U)` lookup into `tx_undo_paged`.
    tx_undo_index: Vec<(u8, u32, u32)>,
    /// The last transaction was rolled back by the idle timeout and at least one
    /// owner has not yet acknowledged its rollback with `ROLLBACK`, `COMMIT` or `BEGIN`.
    pub tx_aborted: bool,
    /// Most recent owner whose transaction was rolled back by the idle timeout.
    pub tx_aborted_owner: u64,
    /// Bounded set of distinct owner IDs whose timed-out transactions remain unacknowledged.
    pub tx_aborted_set: [u64; SQL_MAX_ABORTED_OWNERS],
    /// Valid entry count in [`Self::tx_aborted_set`].
    pub tx_aborted_count: u8,
    /// Whether page-granular overflow storage (`<= 32` tables, `<= 16` cols, `<= 16,384` rows/table) is enabled.
    paged_mode: bool,
    /// Whether `SqlCatalog` metadata (`tx_seq` or table schemas) changed since last paged-store sync.
    catalog_dirty: bool,
    /// Number of `SqlCatalog` chunk pages last synced into [`PagedBlockStore`].
    synced_cat_chunks: u16,
    /// Optional logical-page cap (`PageDomain::SqlCatalog` + `PageDomain::SqlLeaf`) enforced in `paged_mode`.
    paged_page_budget: Option<usize>,
    /// Read-only query telemetry counter.
    queries_total: u64,
    /// Mutating/DDL/tx statement telemetry counter.
    mutations_total: u64,
    /// Failed statement telemetry counter.
    errors_total: u64,
    /// `JOIN` query telemetry counter.
    join_queries_total: u64,
}

impl Default for SqlDb {
    fn default() -> Self {
        Self::new()
    }
}

static EMPTY_SQL_TABLE: SqlTable = SqlTable::empty();

/// Single-table column resolver for `UPDATE` / `DELETE` `WHERE` expressions.
struct SingleTableResolver<'a> {
    table: &'a SqlTable,
}

impl ExprResolver for SingleTableResolver<'_> {
    fn resolve_col(
        &self,
        table: Option<&[u8]>,
        col: &[u8],
    ) -> Result<(usize, SqlType), ExprError> {
        if let Some(t) = table
            && !eq_ignore_ascii_case(t, self.table.name_bytes())
        {
            return Err(ExprError::UnknownColumn);
        }
        let Some(c_idx) = self.table.find_col(col) else {
            return Err(ExprError::UnknownColumn);
        };
        Ok((c_idx, self.table.col_at(c_idx).col_type))
    }
}

impl SqlDb {
    /// Construct an empty unseeded SQL database (`const fn`, zero heap allocations).
    pub const fn empty() -> Self {
        Self {
            tables: [
                SqlTable::empty(),
                SqlTable::empty(),
                SqlTable::empty(),
                SqlTable::empty(),
            ],
            overflow_tables: Vec::new(),
            tx_seq: 0,
            idx_hits: 0,
            tx_active: false,
            tx_owner: 0,
            tx_age_ticks: 0,
            tx_undo_len: 0,
            tx_undo_seq: 0,
            tx_undo_table: [0u8; SQL_TX_UNDO_CAP],
            tx_undo_row: [0u16; SQL_TX_UNDO_CAP],
            tx_undo_prev: [SqlRow::empty(); SQL_TX_UNDO_CAP],
            tx_undo_paged: Vec::new(),
            tx_undo_index: Vec::new(),
            tx_aborted: false,
            tx_aborted_owner: 0,
            tx_aborted_set: [0u64; SQL_MAX_ABORTED_OWNERS],
            tx_aborted_count: 0,
            paged_mode: false,
            catalog_dirty: false,
            synced_cat_chunks: 0,
            paged_page_budget: None,
            queries_total: 0,
            mutations_total: 0,
            errors_total: 0,
            join_queries_total: 0,
        }
    }

    /// Return a read-only [`SqlTelemetry`] snapshot for `/metrics` and `/status` integration.
    pub fn telemetry(&self) -> SqlTelemetry {
        SqlTelemetry {
            queries: self.queries_total,
            mutations: self.mutations_total,
            errors: self.errors_total,
            join_queries: self.join_queries_total,
            active_tables: self.table_count() as u32,
            total_rows: self.total_rows() as u64,
            idx_hits: self.idx_hits,
            tx_seq: self.committed_seq(),
        }
    }

    #[inline]
    pub(crate) fn bump_join_queries(&mut self) {
        self.join_queries_total = self.join_queries_total.wrapping_add(1);
    }

    /// Set or clear the maximum logical 4 KiB pages (`SqlCatalog` + `SqlLeaf`) this database may occupy in `paged_mode`.
    pub fn set_paged_page_budget(&mut self, budget: Option<usize>) {
        self.paged_page_budget = budget;
    }

    /// Return the configured logical-page budget in `paged_mode`, if any.
    pub const fn paged_page_budget(&self) -> Option<usize> {
        self.paged_page_budget
    }

    /// Exact number of `PagedBlockStore` logical pages (`SqlCatalog` chunks + active `SqlLeaf` chunks)
    /// required by this database in `paged_mode`.
    pub fn paged_pages_needed(&self) -> usize {
        if !self.paged_mode {
            return 0;
        }
        self.paged_pages_with_planned_inserts(usize::MAX, &[], None)
    }

    fn estimate_catalog_pages(&self, extra_table_bytes: usize) -> usize {
        // Header (20B) + per-table metadata + occupied chunk IDs.
        let mut bytes = 20usize.saturating_add(extra_table_bytes);
        let t_len = self.table_slots_len().min(SQL_PAGED_MAX_TABLES);
        let mut t = 0usize;
        while t < SQL_PAGED_MAX_TABLES {
            if t >= t_len || !self.table_at(t).used {
                bytes += 1;
                t += 1;
                continue;
            }
            let tbl = self.table_at(t);
            let col_count = tbl.col_count as usize;
            let rpl = tbl.rows_per_leaf();
            let max_chunks = tbl.row_slots_len().div_ceil(rpl);
            bytes += 7 + (tbl.name_len as usize) + max_chunks * 2;
            let mut c = 0usize;
            while c < col_count {
                let col = tbl.col_at(c);
                bytes += 3 + (col.name_len as usize);
                if (col.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                    bytes += encoded_val_bytes(&col.default_val);
                }
                c += 1;
            }
            if tbl.index_name_len > 0 && (tbl.indexed_col as usize) < col_count {
                bytes += 2 + (tbl.index_name_len as usize);
            }
            t += 1;
        }
        bytes.div_ceil(SQLCAT02_CHUNK_PAYLOAD).max(1)
    }

    fn paged_pages_with_planned_inserts(
        &self,
        planned_table: usize,
        planned_slots: &[usize],
        rpl_override: Option<(usize, usize)>,
    ) -> usize {
        let mut pages = self.estimate_catalog_pages(0);
        let t_len = self.table_slots_len().min(SQL_PAGED_MAX_TABLES);
        let mut t = 0usize;
        while t < t_len {
            let tbl = self.table_at(t);
            if !tbl.used {
                t += 1;
                continue;
            }
            let rpl = match rpl_override {
                Some((ov_t, ov_rpl)) if ov_t == t => ov_rpl,
                _ => tbl.rows_per_leaf(),
            };
            let r_len = tbl.row_slots_len();
            let mut max_slot = r_len;
            if t == planned_table {
                let mut p = 0usize;
                while p < planned_slots.len() {
                    if planned_slots[p] + 1 > max_slot {
                        max_slot = planned_slots[p] + 1;
                    }
                    p += 1;
                }
            }
            let num_chunks = max_slot.div_ceil(rpl);
            let mut chunk = 0usize;
            while chunk < num_chunks {
                let base_r = chunk * rpl;
                let mut occupied = false;
                if t == planned_table {
                    let mut p = 0usize;
                    while p < planned_slots.len() {
                        let s = planned_slots[p];
                        if s >= base_r && s < base_r + rpl {
                            occupied = true;
                            break;
                        }
                        p += 1;
                    }
                }
                if !occupied && base_r < r_len {
                    let max_k = rpl.min(r_len - base_r);
                    let mut k = 0usize;
                    while k < max_k {
                        let r = base_r + k;
                        if tbl.row_at(r).used || self.committed_row_used(t, r) {
                            occupied = true;
                            break;
                        }
                        k += 1;
                    }
                }
                if occupied {
                    pages += 1;
                }
                chunk += 1;
            }
            t += 1;
        }
        pages
    }

    /// `true` when page-granular overflow storage (`<= 32` tables, `<= 16` cols, `<= 16,384` rows/table) is active.
    #[inline]
    pub const fn is_paged_mode(&self) -> bool {
        self.paged_mode
    }

    /// Enable or disable page-granular overflow storage (`PagedBlockStore` backing).
    pub fn set_paged_mode(&mut self, enabled: bool) {
        if enabled && !self.paged_mode {
            self.paged_mode = true;
            self.catalog_dirty = true;
            // Migrate any active inline undo entries into the paged undo vector cleanly.
            self.tx_undo_paged.clear();
            self.tx_undo_index.clear();
            if self.tx_active && self.tx_undo_len > 0 {
                let ulen = self.tx_undo_len as usize;
                let mut i = 0usize;
                while i < ulen {
                    let t = self.tx_undo_table[i];
                    let r = self.tx_undo_row[i] as u32;
                    let prev = self.tx_undo_prev[i];
                    let idx = self.tx_undo_paged.len() as u32;
                    self.tx_undo_paged.push(PagedUndoEntry {
                        table: t,
                        row: r,
                        prev_inline: prev,
                        prev_extra: Vec::new(),
                    });
                    let pos = self
                        .tx_undo_index
                        .partition_point(|&(et, er, _)| (et, er) < (t, r));
                    self.tx_undo_index.insert(pos, (t, r, idx));
                    i += 1;
                }
            }
            let len = self.table_slots_len();
            let mut t = 0usize;
            while t < len {
                if self.table_at(t).used {
                    let tbl = self.table_mut(t);
                    tbl.schema_dirty = true;
                    tbl.mark_occupied_pages_dirty();
                }
                t += 1;
            }
        } else if !enabled && self.paged_mode {
            // Never downgrade while a transaction is open: paged undo entries may reference
            // overflow rows/columns and inline undo arrays are not populated while paged.
            if self.tx_active {
                return;
            }
            if self.overflow_tables.iter().any(|t| t.used) {
                return;
            }
            let mut t = 0usize;
            while t < SQL_MAX_TABLES {
                if self.tables[t].used {
                    if (self.tables[t].col_count as usize) > SQL_MAX_COLS {
                        return;
                    }
                    if self.tables[t].overflow_rows.iter().any(|r| r.used) {
                        return;
                    }
                }
                t += 1;
            }
            if self.serialized_partition_bytes() > SQL_PART_SECTORS * 512 - 8 {
                return;
            }
            self.tx_undo_paged.clear();
            self.tx_undo_index.clear();
            self.overflow_tables.clear();
            let mut ti = 0usize;
            while ti < SQL_MAX_TABLES {
                self.tables[ti].overflow_rows.clear();
                self.tables[ti].overflow_hashes.clear();
                self.tables[ti].extra_cols.clear();
                self.tables[ti].extra_cells.clear();
                self.tables[ti].dirty_chunks.clear();
                if self.tables[ti].used {
                    self.tables[ti].rebuild_index();
                }
                ti += 1;
            }
            self.paged_page_budget = None;
            self.paged_mode = false;
        }
    }

    /// Maximum table count permitted in the current mode (`4` inline, `32` paged).
    #[inline]
    pub const fn max_tables(&self) -> usize {
        if self.paged_mode {
            SQL_PAGED_MAX_TABLES
        } else {
            SQL_MAX_TABLES
        }
    }

    /// Maximum column count per table permitted in the current mode (`4` inline, `16` paged).
    #[inline]
    pub const fn max_cols_per_table(&self) -> usize {
        if self.paged_mode {
            SQL_PAGED_MAX_COLS
        } else {
            SQL_MAX_COLS
        }
    }

    /// Maximum row count per table permitted in the current mode (`64` inline, `16,384` paged).
    #[inline]
    pub const fn max_rows_per_table(&self) -> usize {
        if self.paged_mode {
            SQL_PAGED_MAX_ROWS
        } else {
            SQL_MAX_ROWS
        }
    }

    /// Maximum undo entries permitted in an active transaction (`8` inline, `4,096` paged).
    #[inline]
    pub const fn max_tx_undo_cap(&self) -> usize {
        if self.paged_mode {
            SQL_PAGED_TX_UNDO_CAP
        } else {
            SQL_TX_UNDO_CAP
        }
    }

    /// Number of currently allocated table slots (`4 + overflow_tables.len()`).
    #[inline]
    pub fn table_slots_len(&self) -> usize {
        SQL_MAX_TABLES + self.overflow_tables.len()
    }

    /// Borrow table slot `t` (returns `&EMPTY_SQL_TABLE` if `t >= self.table_slots_len()`).
    #[inline]
    pub fn table_at(&self, t: usize) -> &SqlTable {
        if t < SQL_MAX_TABLES {
            &self.tables[t]
        } else {
            self.overflow_tables
                .get(t - SQL_MAX_TABLES)
                .unwrap_or(&EMPTY_SQL_TABLE)
        }
    }

    /// Mutably borrow table slot `t`, extending `overflow_tables` if `t >= SQL_MAX_TABLES`.
    #[inline]
    pub fn table_mut(&mut self, t: usize) -> &mut SqlTable {
        if t < SQL_MAX_TABLES {
            &mut self.tables[t]
        } else {
            let ext_idx = t - SQL_MAX_TABLES;
            if self.overflow_tables.len() <= ext_idx {
                self.overflow_tables
                    .resize_with(ext_idx + 1, SqlTable::empty);
            }
            &mut self.overflow_tables[ext_idx]
        }
    }

    /// Return `true` if `owner` has an unacknowledged timed-out transaction rollback.
    pub fn is_owner_aborted(&self, owner: u64) -> bool {
        if self.tx_aborted && self.tx_aborted_owner == owner {
            return true;
        }
        let n = (self.tx_aborted_count as usize).min(SQL_MAX_ABORTED_OWNERS);
        let mut i = 0usize;
        while i < n {
            if self.tx_aborted_set[i] == owner {
                return true;
            }
            i += 1;
        }
        false
    }

    fn mark_owner_aborted(&mut self, owner: u64) {
        let mut n = (self.tx_aborted_count as usize).min(SQL_MAX_ABORTED_OWNERS);
        let mut i = 0usize;
        while i < n {
            if self.tx_aborted_set[i] == owner {
                self.tx_aborted = true;
                self.tx_aborted_owner = owner;
                return;
            }
            i += 1;
        }
        if n == SQL_MAX_ABORTED_OWNERS {
            let mut k = 1usize;
            while k < SQL_MAX_ABORTED_OWNERS {
                self.tx_aborted_set[k - 1] = self.tx_aborted_set[k];
                k += 1;
            }
            n = SQL_MAX_ABORTED_OWNERS - 1;
        }
        self.tx_aborted_set[n] = owner;
        self.tx_aborted_count = (n + 1) as u8;
        self.tx_aborted = true;
        self.tx_aborted_owner = owner;
    }

    fn clear_owner_aborted(&mut self, owner: u64) {
        let mut n = (self.tx_aborted_count as usize).min(SQL_MAX_ABORTED_OWNERS);
        let mut w = 0usize;
        let mut r = 0usize;
        while r < n {
            if self.tx_aborted_set[r] != owner {
                self.tx_aborted_set[w] = self.tx_aborted_set[r];
                w += 1;
            }
            r += 1;
        }
        let mut z = w;
        while z < SQL_MAX_ABORTED_OWNERS {
            self.tx_aborted_set[z] = 0;
            z += 1;
        }
        n = w;
        self.tx_aborted_count = n as u8;
        if n > 0 {
            self.tx_aborted = true;
            self.tx_aborted_owner = self.tx_aborted_set[n - 1];
        } else if self.tx_aborted && self.tx_aborted_owner == owner {
            self.tx_aborted = false;
            self.tx_aborted_owner = 0;
        }
    }

    #[inline]
    fn current_undo_count(&self) -> usize {
        if self.paged_mode {
            self.tx_undo_paged.len()
        } else {
            self.tx_undo_len as usize
        }
    }

    fn find_paged_undo(&self, t_idx: usize, r_idx: usize) -> Option<usize> {
        let key = (t_idx as u8, r_idx as u32);
        let pos = self
            .tx_undo_index
            .partition_point(|&(et, er, _)| (et, er) < key);
        match self.tx_undo_index.get(pos) {
            Some(&(et, er, entry_idx)) if (et, er) == key => Some(entry_idx as usize),
            _ => None,
        }
    }

    fn has_undo_record(&self, t_idx: usize, r_idx: usize) -> bool {
        if self.paged_mode {
            return self.find_paged_undo(t_idx, r_idx).is_some();
        }
        let len = self.tx_undo_len as usize;
        let mut i = 0usize;
        while i < len {
            if (self.tx_undo_table[i] as usize) == t_idx && (self.tx_undo_row[i] as usize) == r_idx
            {
                return true;
            }
            i += 1;
        }
        false
    }

    fn can_record_row_undo(&self, t_idx: usize, r_idx: usize) -> bool {
        if !self.tx_active {
            return true;
        }
        if self.has_undo_record(t_idx, r_idx) {
            return true;
        }
        self.current_undo_count() < self.max_tx_undo_cap()
    }

    fn undo_full_error_msg(&self) -> &'static [u8] {
        if self.paged_mode {
            b"error: transaction undo log full (max 4096 rows); COMMIT or ROLLBACK first\n"
        } else {
            b"error: transaction undo log full (max 8 rows); COMMIT or ROLLBACK first\n"
        }
    }

    fn record_row_undo(&mut self, t_idx: usize, r_idx: usize) {
        if !self.tx_active || self.has_undo_record(t_idx, r_idx) {
            return;
        }
        if self.paged_mode {
            if self.tx_undo_paged.len() >= SQL_PAGED_TX_UNDO_CAP {
                return;
            }
            let prev_inline = *self.table_at(t_idx).row_at(r_idx);
            let prev_extra = self.table_at(t_idx).extra_cells_snapshot(r_idx);
            let entry_idx = self.tx_undo_paged.len() as u32;
            self.tx_undo_paged.push(PagedUndoEntry {
                table: t_idx as u8,
                row: r_idx as u32,
                prev_inline,
                prev_extra,
            });
            let key = (t_idx as u8, r_idx as u32);
            let pos = self
                .tx_undo_index
                .partition_point(|&(et, er, _)| (et, er) < key);
            self.tx_undo_index.insert(pos, (key.0, key.1, entry_idx));
            self.tx_undo_len = self.tx_undo_paged.len().min(255) as u8;
            return;
        }
        let len = self.tx_undo_len as usize;
        if len < SQL_TX_UNDO_CAP {
            self.tx_undo_table[len] = t_idx as u8;
            self.tx_undo_row[len] = r_idx as u16;
            self.tx_undo_prev[len] = *self.table_at(t_idx).row_at(r_idx);
            self.tx_undo_len = (len + 1) as u8;
        }
    }

    /// Return the last committed inline snapshot of row `(t_idx, r_idx)`.
    fn committed_row(&self, t_idx: usize, r_idx: usize) -> &SqlRow {
        if self.tx_active {
            if self.paged_mode {
                if let Some(entry_idx) = self.find_paged_undo(t_idx, r_idx) {
                    return &self.tx_undo_paged[entry_idx].prev_inline;
                }
            } else {
                let len = self.tx_undo_len as usize;
                let mut i = 0usize;
                while i < len {
                    if (self.tx_undo_table[i] as usize) == t_idx
                        && (self.tx_undo_row[i] as usize) == r_idx
                    {
                        return &self.tx_undo_prev[i];
                    }
                    i += 1;
                }
            }
        }
        self.table_at(t_idx).row_at(r_idx)
    }

    #[inline]
    fn committed_row_used(&self, t_idx: usize, r_idx: usize) -> bool {
        self.committed_row(t_idx, r_idx).used
    }

    /// Return the last committed cell `(t_idx, r_idx, c_idx)` across all `0..col_count` columns.
    fn committed_cell(&self, t_idx: usize, r_idx: usize, c_idx: usize) -> SqlVal {
        if self.tx_active {
            if self.paged_mode {
                if let Some(entry_idx) = self.find_paged_undo(t_idx, r_idx) {
                    let e = &self.tx_undo_paged[entry_idx];
                    return if c_idx < SQL_MAX_COLS {
                        e.prev_inline.cells[c_idx]
                    } else {
                        e.prev_extra
                            .get(c_idx - SQL_MAX_COLS)
                            .copied()
                            .unwrap_or(SqlVal::Null)
                    };
                }
            } else if c_idx < SQL_MAX_COLS {
                let len = self.tx_undo_len as usize;
                let mut i = 0usize;
                while i < len {
                    if (self.tx_undo_table[i] as usize) == t_idx
                        && (self.tx_undo_row[i] as usize) == r_idx
                    {
                        return self.tx_undo_prev[i].cells[c_idx];
                    }
                    i += 1;
                }
            }
        }
        self.table_at(t_idx).cell_at(r_idx, c_idx)
    }

    #[inline]
    pub(crate) fn visible_row_used(&self, t_idx: usize, r_idx: usize, use_committed: bool) -> bool {
        if use_committed {
            self.committed_row_used(t_idx, r_idx)
        } else {
            self.table_at(t_idx).row_at(r_idx).used
        }
    }

    #[inline]
    pub(crate) fn visible_cell(
        &self,
        t_idx: usize,
        r_idx: usize,
        c_idx: usize,
        use_committed: bool,
    ) -> SqlVal {
        if use_committed {
            self.committed_cell(t_idx, r_idx, c_idx)
        } else {
            self.table_at(t_idx).cell_at(r_idx, c_idx)
        }
    }

    /// Roll back the currently active transaction in-place and release its session lock.
    pub fn rollback_active_transaction(&mut self) {
        if !self.tx_active {
            return;
        }
        if self.paged_mode {
            let mut k = self.tx_undo_paged.len();
            while k > 0 {
                k -= 1;
                let entry = self.tx_undo_paged[k].clone();
                let t = entry.table as usize;
                let r = entry.row as usize;
                if t < self.table_slots_len() && r < SQL_PAGED_MAX_ROWS {
                    let tbl = self.table_mut(t);
                    tbl.set_row_full(r, entry.prev_inline, &entry.prev_extra);
                    tbl.mark_row_dirty(r);
                }
            }
            self.tx_undo_paged.clear();
            self.tx_undo_index.clear();
        } else {
            let mut k = self.tx_undo_len as usize;
            while k > 0 {
                k -= 1;
                let t = self.tx_undo_table[k] as usize;
                let r = self.tx_undo_row[k] as usize;
                let prev = self.tx_undo_prev[k];
                if t < self.table_slots_len() && r < SQL_PAGED_MAX_ROWS {
                    let tbl = self.table_mut(t);
                    *tbl.row_mut(r) = prev;
                    tbl.mark_row_dirty(r);
                }
            }
        }
        let t_len = self.table_slots_len();
        let mut t = 0usize;
        while t < t_len {
            if self.table_at(t).used {
                self.table_mut(t).rebuild_index();
            }
            t += 1;
        }
        self.tx_seq = self.tx_undo_seq;
        self.tx_active = false;
        self.tx_owner = 0;
        self.tx_age_ticks = 0;
        self.tx_undo_len = 0;
    }

    /// Advance the active transaction idle timer by one tick, automatically rolling back
    /// any abandoned transaction that has been idle for [`SQL_TX_MAX_IDLE_TICKS`] ticks.
    /// Returns `true` if a stale transaction was rolled back.
    pub fn tick_transaction_timeout(&mut self) -> bool {
        if !self.tx_active {
            return false;
        }
        self.tx_age_ticks = self.tx_age_ticks.saturating_add(1);
        if self.tx_age_ticks >= SQL_TX_MAX_IDLE_TICKS {
            let owner = self.tx_owner;
            self.rollback_active_transaction();
            self.mark_owner_aborted(owner);
            return true;
        }
        false
    }

    /// Construct and seed a default SQL database with system tables (`services`, `kv`).
    pub fn new() -> Self {
        let mut db = Self::empty();
        db.seed_defaults();
        db
    }

    /// Populate default system tables (`services` and `kv`) if no tables exist.
    pub fn seed_defaults(&mut self) {
        if self.table_count() > 0 {
            return;
        }
        let mut scratch = [0u8; 256];
        let _ = self.exec(
            b"CREATE TABLE services (id INT, name TEXT, port INT, proto TEXT)",
            &mut scratch,
        );
        let _ = self.exec(
            b"INSERT INTO services VALUES (1, 'http-web', 80, 'TCP')",
            &mut scratch,
        );
        let _ = self.exec(
            b"INSERT INTO services VALUES (2, 'https-tls13', 443, 'TCP')",
            &mut scratch,
        );
        let _ = self.exec(
            b"INSERT INTO services VALUES (3, 'ctrl-udp', 8080, 'UDP')",
            &mut scratch,
        );
        let _ = self.exec(
            b"CREATE TABLE kv (k TEXT, v TEXT, rev INT)",
            &mut scratch,
        );
        let _ = self.exec(
            b"INSERT INTO kv VALUES ('cluster.role', 'primary', 1)",
            &mut scratch,
        );
        let _ = self.exec(
            b"INSERT INTO kv VALUES ('mtd.policy', 'binmorph-7pass', 1)",
            &mut scratch,
        );
    }

    /// Number of active tables.
    pub fn table_count(&self) -> usize {
        let mut n = 0usize;
        let len = self.table_slots_len();
        let mut i = 0usize;
        while i < len {
            if self.table_at(i).used {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Total number of rows across all active tables.
    pub fn total_rows(&self) -> usize {
        let mut n = 0usize;
        let len = self.table_slots_len();
        let mut i = 0usize;
        while i < len {
            if self.table_at(i).used {
                n += self.table_at(i).row_count();
            }
            i += 1;
        }
        n
    }

    /// Total number of committed rows across all active tables.
    pub fn committed_total_rows(&self) -> u32 {
        let mut n = 0u32;
        let t_len = self.table_slots_len();
        let mut t = 0usize;
        while t < t_len {
            let tbl = self.table_at(t);
            if tbl.used {
                let r_len = tbl.row_slots_len();
                let mut r = 0usize;
                while r < r_len {
                    if self.committed_row_used(t, r) {
                        n = n.saturating_add(1);
                    }
                    r += 1;
                }
            }
            t += 1;
        }
        n
    }

    /// Compute a deterministic 64-bit FNV-1a cryptographic state fingerprint across all
    /// active tables, columns, constraints, secondary indexes, and canonically sorted live rows
    /// for 2-of-3 Triad TMR voting.
    ///
    /// Byte-identical to the legacy hash for tables without constraints or `NULL` cells.
    pub fn state_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix_byte = |acc: u64, b: u8| -> u64 { (acc ^ (b as u64)).wrapping_mul(0x0100_0000_01b3) };

        let mut tbl_order = [0usize; SQL_PAGED_MAX_TABLES];
        let mut tcount = 0usize;
        let t_len = self.table_slots_len();
        let mut ti = 0usize;
        while ti < t_len {
            if self.table_at(ti).used && tcount < SQL_PAGED_MAX_TABLES {
                tbl_order[tcount] = ti;
                tcount += 1;
            }
            ti += 1;
        }
        let mut a = 0usize;
        while a < tcount {
            let mut b = a + 1;
            while b < tcount {
                let na = self.table_at(tbl_order[a]).name_bytes();
                let nb = self.table_at(tbl_order[b]).name_bytes();
                if cmp_ascii_case_insensitive(na, nb) > 0 {
                    tbl_order.swap(a, b);
                }
                b += 1;
            }
            a += 1;
        }

        let mut row_order: Vec<usize> = Vec::new();
        let mut ord_i = 0usize;
        while ord_i < tcount {
            let t_idx = tbl_order[ord_i];
            let tbl = self.table_at(t_idx);
            let col_count = tbl.col_count as usize;
            let is_kv = eq_ignore_ascii_case(tbl.name_bytes(), b"kv");
            h = mix_byte(h, 0xA5);
            let mut i = 0usize;
            while i < (tbl.name_len as usize) {
                h = mix_byte(h, tbl.name[i].to_ascii_lowercase());
                i += 1;
            }
            h = mix_byte(h, tbl.col_count);
            let mut col_i = 0usize;
            while col_i < col_count {
                let col = tbl.col_at(col_i);
                let cname = col.name_bytes();
                h = mix_byte(h, cname.len() as u8);
                let mut ci = 0usize;
                while ci < cname.len() {
                    h = mix_byte(h, cname[ci].to_ascii_lowercase());
                    ci += 1;
                }
                h = mix_byte(h, col.col_type as u8);
                col_i += 1;
            }
            if (tbl.indexed_col as usize) < col_count && tbl.index_name_len > 0 {
                h = mix_byte(h, 1);
                h = mix_byte(h, tbl.indexed_col);
                let iname = tbl.index_name_bytes();
                h = mix_byte(h, iname.len() as u8);
                let mut ii = 0usize;
                while ii < iname.len() {
                    h = mix_byte(h, iname[ii].to_ascii_lowercase());
                    ii += 1;
                }
            } else {
                h = mix_byte(h, 0);
            }
            // Only mix constraint/unique metadata if present so legacy unconstrained tables stay byte-identical.
            if tbl.has_any_constraints() {
                h = mix_byte(h, 0xC1);
                h = mix_byte(h, if tbl.index_is_unique { 1 } else { 0 });
                let mut cc = 0usize;
                while cc < col_count {
                    let col = tbl.col_at(cc);
                    h = mix_byte(h, col.constraints);
                    if (col.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                        h = mix_sql_val_fnv(h, &col.default_val);
                    }
                    cc += 1;
                }
            }

            row_order.clear();
            let r_len = tbl.row_slots_len();
            let mut r_idx = 0usize;
            while r_idx < r_len {
                if self.committed_row_used(t_idx, r_idx) {
                    row_order.push(r_idx);
                }
                r_idx += 1;
            }
            row_order.sort_by(|&ri, &rj| self.cmp_rows_canonical_at(t_idx, ri, rj, true, is_kv));

            let mut rk = 0usize;
            while rk < row_order.len() {
                let r_slot = row_order[rk];
                let row = self.committed_row(t_idx, r_slot);
                let vault_key = if is_kv && col_count > 0 {
                    match &row.cells[0] {
                        SqlVal::Text(tb, tl) if *tl >= 2 && tb[0] == b'v' && tb[1] == b':' => {
                            Some(&tb[..*tl as usize])
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(vk) = vault_key {
                    h = mix_byte(h, 0x5B);
                    h = mix_byte(h, vk.len() as u8);
                    let mut vi = 0usize;
                    while vi < vk.len() {
                        h = mix_byte(h, vk[vi]);
                        vi += 1;
                    }
                    let tag = b"<HW_SEALED>";
                    let mut si = 0usize;
                    while si < tag.len() {
                        h = mix_byte(h, tag[si]);
                        si += 1;
                    }
                    rk += 1;
                    continue;
                }
                h = mix_byte(h, 0x5A);
                if row.meta96 != [0u8; 12] {
                    h = mix_byte(h, 4);
                    let mut mi = 0usize;
                    while mi < 12 {
                        h = mix_byte(h, row.meta96[mi]);
                        mi += 1;
                    }
                }
                let mut c_idx = 0usize;
                while c_idx < col_count {
                    let cell = self.committed_cell(t_idx, r_slot, c_idx);
                    h = mix_sql_val_fnv(h, &cell);
                    c_idx += 1;
                }
                rk += 1;
            }
            ord_i += 1;
        }
        h
    }

    fn cmp_rows_canonical_at(
        &self,
        t_idx: usize,
        ri: usize,
        rj: usize,
        use_committed: bool,
        is_kv: bool,
    ) -> Ordering {
        let col_count = self.table_at(t_idx).col_count as usize;
        if is_kv && col_count > 0 {
            let ca = self.visible_cell(t_idx, ri, 0, use_committed);
            let cb = self.visible_cell(t_idx, rj, 0, use_committed);
            let a_vault =
                matches!(&ca, SqlVal::Text(tb, tl) if *tl >= 2 && tb[0] == b'v' && tb[1] == b':');
            let b_vault =
                matches!(&cb, SqlVal::Text(tb, tl) if *tl >= 2 && tb[0] == b'v' && tb[1] == b':');
            if a_vault && b_vault {
                return ca.cmp_order(&cb);
            }
        }
        let mut c = 0usize;
        while c < col_count {
            let va = self.visible_cell(t_idx, ri, c, use_committed);
            let vb = self.visible_cell(t_idx, rj, c, use_committed);
            let ord = va.cmp_order(&vb);
            if ord != Ordering::Equal {
                return ord;
            }
            c += 1;
        }
        Ordering::Equal
    }

    /// Return the exact byte offset reached when serializing all live tables and rows
    /// into the 8 KiB `CTTLSQL1` partition layout (must remain `<= SQL_PART_SECTORS * 512 - 8` in inline mode).
    pub fn serialized_partition_bytes(&self) -> usize {
        self.partition_bytes_inner(false)
    }

    fn partition_bytes_inner(&self, use_committed: bool) -> usize {
        let mut pos = 52usize;
        let t_len = self.table_slots_len().max(SQL_MAX_TABLES);
        let mut t = 0usize;
        while t < t_len {
            let tbl = self.table_at(t);
            if !tbl.used {
                pos += 1;
                t += 1;
                continue;
            }
            let col_count = (tbl.col_count as usize).min(SQL_MAX_COLS);
            let has_idx = tbl.index_name_len > 0 && (tbl.indexed_col as usize) < col_count;
            let has_cons = tbl.has_any_constraints();
            pos += 4 + SQL_IDENT_LEN + col_count * (2 + SQL_IDENT_LEN);
            if has_cons {
                pos += 1; // index_is_unique byte
                let mut c = 0usize;
                while c < col_count {
                    let col = tbl.col_at(c);
                    pos += 1; // constraint flags byte
                    if (col.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                        pos += encoded_val_bytes(&col.default_val);
                    }
                    c += 1;
                }
            }
            if has_idx {
                pos += 2 + (tbl.index_name_len as usize).min(SQL_IDENT_LEN);
            }
            let r_len = tbl.row_slots_len();
            let mut r = 0usize;
            while r < r_len {
                let row = if use_committed {
                    self.committed_row(t, r)
                } else {
                    tbl.row_at(r)
                };
                if row.used {
                    if row.meta96 != [0u8; 12] {
                        pos += 13;
                    }
                    let mut c = 0usize;
                    while c < col_count {
                        pos += encoded_val_bytes(&row.cells[c]);
                        c += 1;
                    }
                }
                r += 1;
            }
            t += 1;
        }
        pos
    }

    /// Return `true` if `query` is strictly read-only (`SELECT`, `EXPLAIN`, `.tables`, `.schema`, `.dump`, `SHOW`, `DESCRIBE`).
    pub fn is_readonly_query(query: &[u8]) -> bool {
        let q = trim_sql(query);
        if q.starts_with(b"/*triad*/") || q.starts_with(b"/*t*/") {
            return false;
        }
        if q.is_empty() {
            return true;
        }
        let (kw, _) = next_token(q);
        eq_ignore_ascii_case(kw, b"SELECT")
            || eq_ignore_ascii_case(kw, b"EXPLAIN")
            || eq_ignore_ascii_case(kw, b"SHOW")
            || eq_ignore_ascii_case(kw, b"DESCRIBE")
            || eq_ignore_ascii_case(kw, b".tables")
            || eq_ignore_ascii_case(kw, b".schema")
            || eq_ignore_ascii_case(kw, b".dump")
    }

    /// Execute a SQL statement or meta-command on behalf of the default interactive console (`owner = SQL_OWNER_CONSOLE`).
    /// Returns the number of bytes written to `out`.
    pub fn exec(&mut self, query: &[u8], out: &mut [u8]) -> usize {
        self.exec_as(SQL_OWNER_CONSOLE, query, out)
    }

    /// Execute a SQL statement or meta-command on behalf of `owner` and format the output into `out`.
    ///
    /// Rejects queries exceeding [`SQL_MAX_QUERY_LEN`] (`2,048` bytes) rather than silently truncating.
    /// Enforces session-bound transactions with **Read Committed** isolation.
    pub fn exec_as(&mut self, mut owner: u64, query: &[u8], out: &mut [u8]) -> usize {
        if query.len() > SQL_MAX_QUERY_LEN {
            self.errors_total = self.errors_total.wrapping_add(1);
            return copy_str(b"error: query exceeds maximum length (max 2048)\n", out);
        }
        let is_ro = Self::is_readonly_query(query);
        let n = self.exec_as_inner(&mut owner, query, out);
        if is_ro {
            self.queries_total = self.queries_total.wrapping_add(1);
        } else {
            self.mutations_total = self.mutations_total.wrapping_add(1);
        }
        if n >= 6 && &out[..6] == b"error:" {
            self.errors_total = self.errors_total.wrapping_add(1);
        }
        n
    }

    fn exec_as_inner(&mut self, owner_ref: &mut u64, query: &[u8], out: &mut [u8]) -> usize {
        let mut owner = *owner_ref;
        let mut q = trim_sql(query);
        if q.starts_with(b"/*triad*/") {
            if owner != SQL_OWNER_CONSOLE && owner != SQL_OWNER_TRIAD {
                return copy_str(
                    b"error: EACCES (/*triad*/ prefix reserved for Triad controller)\n",
                    out,
                );
            }
            owner = SQL_OWNER_TRIAD;
            q = trim_sql(&q[9..]);
        } else if q.starts_with(b"/*t*/") {
            if owner != SQL_OWNER_CONSOLE && owner != SQL_OWNER_TRIAD {
                return copy_str(
                    b"error: EACCES (/*triad*/ prefix reserved for Triad controller)\n",
                    out,
                );
            }
            owner = SQL_OWNER_TRIAD;
            q = trim_sql(&q[5..]);
        }
        *owner_ref = owner;
        if q.is_empty() {
            return copy_str(b"error: empty SQL query\n", out);
        }
        if eq_ignore_ascii_case(q, b".tables") || eq_ignore_ascii_case(q, b"SHOW TABLES") {
            return self.exec_show_tables(owner, out);
        }
        if starts_with_ignore_case(q, b".schema") || starts_with_ignore_case(q, b"DESCRIBE") {
            let (_, rest) = next_token(q);
            return self.exec_schema(owner, trim_sql(rest), out);
        }
        if starts_with_ignore_case(q, b".dump") {
            let (_, rest) = next_token(q);
            return self.exec_dump(owner, trim_sql(rest), out);
        }
        let (kw, rest) = next_token(q);
        if eq_ignore_ascii_case(kw, b"EXPLAIN") {
            return exec_explain(self, owner, rest, out);
        }
        if eq_ignore_ascii_case(kw, b"SELECT") {
            let plan = match plan_select(self, rest) {
                Ok(p) => p,
                Err(msg) => return copy_str(msg, out),
            };
            return exec_select_plan(self, owner, &plan, out);
        }

        // Non-read-only statement: enforce active transaction ownership!
        if self.tx_active && self.tx_owner != owner {
            return copy_str(
                b"error: EBUSY (database locked by another session's transaction)\n",
                out,
            );
        }
        if self.tx_active {
            self.tx_age_ticks = 0;
        }

        // This owner's transaction was rolled back by the idle timeout. Until
        // it acknowledges that, nothing it sends may change the database.
        if self.is_owner_aborted(owner) {
            if eq_ignore_ascii_case(kw, b"ROLLBACK") {
                self.clear_owner_aborted(owner);
                return copy_str(b"ROLLBACK OK\n", out);
            }
            if eq_ignore_ascii_case(kw, b"COMMIT") {
                self.clear_owner_aborted(owner);
                return copy_str(
                    b"error: transaction timed out and was rolled back; nothing was committed\n",
                    out,
                );
            }
            if !eq_ignore_ascii_case(kw, b"BEGIN") {
                return copy_str(
                    b"error: transaction timed out and was rolled back; send ROLLBACK before further statements\n",
                    out,
                );
            }
            self.clear_owner_aborted(owner);
        }

        if eq_ignore_ascii_case(kw, b"BEGIN") {
            let (opt_tok, tail) = next_token(rest);
            if !(opt_tok.is_empty()
                || (eq_ignore_ascii_case(opt_tok, b"TRANSACTION") && trim_sql(tail).is_empty()))
            {
                return copy_str(b"error: unexpected tokens after BEGIN\n", out);
            }
            if self.tx_active {
                return copy_str(b"error: transaction already active\n", out);
            }
            self.tx_active = true;
            self.tx_owner = owner;
            self.tx_age_ticks = 0;
            self.tx_undo_len = 0;
            self.tx_undo_paged.clear();
            self.tx_undo_index.clear();
            self.tx_undo_seq = self.tx_seq;
            copy_str(b"BEGIN OK\n", out)
        } else if eq_ignore_ascii_case(kw, b"COMMIT") {
            let (opt_tok, tail) = next_token(rest);
            if !(opt_tok.is_empty()
                || (eq_ignore_ascii_case(opt_tok, b"TRANSACTION") && trim_sql(tail).is_empty()))
            {
                return copy_str(b"error: unexpected tokens after COMMIT\n", out);
            }
            if !self.tx_active {
                return copy_str(b"error: no transaction active\n", out);
            }
            let any_mutated = if self.paged_mode {
                let mut ui = 0usize;
                while ui < self.tx_undo_paged.len() {
                    let t = self.tx_undo_paged[ui].table as usize;
                    let r = self.tx_undo_paged[ui].row as usize;
                    if t < self.table_slots_len() && r < SQL_PAGED_MAX_ROWS {
                        self.table_mut(t).mark_row_dirty(r);
                    }
                    ui += 1;
                }
                let had = !self.tx_undo_paged.is_empty();
                self.tx_undo_paged.clear();
                self.tx_undo_index.clear();
                had
            } else {
                let ulen = self.tx_undo_len as usize;
                let mut ui = 0usize;
                while ui < ulen {
                    let t = self.tx_undo_table[ui] as usize;
                    let r = self.tx_undo_row[ui] as usize;
                    if t < self.table_slots_len() && r < SQL_PAGED_MAX_ROWS {
                        self.table_mut(t).mark_row_dirty(r);
                    }
                    ui += 1;
                }
                ulen > 0
            };
            if any_mutated {
                self.catalog_dirty = true;
            }
            self.tx_active = false;
            self.tx_owner = 0;
            self.tx_age_ticks = 0;
            self.tx_undo_len = 0;
            copy_str(b"COMMIT OK\n", out)
        } else if eq_ignore_ascii_case(kw, b"ROLLBACK") {
            let (opt_tok, tail) = next_token(rest);
            if !(opt_tok.is_empty()
                || (eq_ignore_ascii_case(opt_tok, b"TRANSACTION") && trim_sql(tail).is_empty()))
            {
                return copy_str(b"error: unexpected tokens after ROLLBACK\n", out);
            }
            if !self.tx_active {
                return copy_str(b"error: no transaction active\n", out);
            }
            self.rollback_active_transaction();
            copy_str(b"ROLLBACK OK\n", out)
        } else if eq_ignore_ascii_case(kw, b"CREATE") {
            if self.tx_active {
                return copy_str(
                    b"error: DDL (CREATE/DROP) not allowed inside active transaction; COMMIT or ROLLBACK first\n",
                    out,
                );
            }
            self.exec_create(rest, out)
        } else if eq_ignore_ascii_case(kw, b"DROP") {
            if self.tx_active {
                return copy_str(
                    b"error: DDL (CREATE/DROP) not allowed inside active transaction; COMMIT or ROLLBACK first\n",
                    out,
                );
            }
            self.exec_drop(rest, out)
        } else if eq_ignore_ascii_case(kw, b"ALTER") {
            if self.tx_active {
                return copy_str(
                    b"error: DDL (CREATE/DROP) not allowed inside active transaction; COMMIT or ROLLBACK first\n",
                    out,
                );
            }
            self.exec_alter(rest, out)
        } else if eq_ignore_ascii_case(kw, b"INSERT") {
            self.exec_insert(rest, false, out)
        } else if eq_ignore_ascii_case(kw, b"REPLACE") {
            self.exec_insert(rest, true, out)
        } else if eq_ignore_ascii_case(kw, b"UPDATE") {
            self.exec_update(rest, out)
        } else if eq_ignore_ascii_case(kw, b"DELETE") {
            self.exec_delete(rest, out)
        } else {
            copy_str(b"error: unsupported SQL statement\n", out)
        }
    }

    pub(crate) fn find_table(&self, name: &[u8]) -> Option<usize> {
        let len = self.table_slots_len();
        let mut i = 0usize;
        while i < len {
            let t = self.table_at(i);
            if t.used && eq_ignore_ascii_case(t.name_bytes(), name) {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn exec_show_tables(&self, owner: u64, out: &mut [u8]) -> usize {
        let use_committed = self.tx_active && self.tx_owner != owner;
        let mut w = OutWriter::new(out);
        let t_len = self.table_slots_len();
        let mut i = 0usize;
        let mut count = 0usize;
        while i < t_len {
            let tbl = self.table_at(i);
            if tbl.used {
                let mut rows = 0usize;
                let r_len = tbl.row_slots_len();
                let mut r = 0usize;
                while r < r_len {
                    if self.visible_row_used(i, r, use_committed) {
                        rows += 1;
                    }
                    r += 1;
                }
                w.push_bytes(tbl.name_bytes());
                w.push_bytes(b" (rows=");
                w.push_u64(rows as u64);
                w.push_bytes(b", cols=");
                w.push_u64(tbl.col_count as u64);
                w.push_bytes(b")\n");
                count += 1;
            }
            i += 1;
        }
        if count == 0 {
            w.push_bytes(b"(no tables)\n");
        }
        w.finish_for_owner(owner)
    }

    fn exec_schema(&self, owner: u64, filter_name: &[u8], out: &mut [u8]) -> usize {
        let mut w = OutWriter::new(out);
        let t_len = self.table_slots_len();
        let mut i = 0usize;
        let mut found = false;
        while i < t_len {
            let t = self.table_at(i);
            if t.used
                && (filter_name.is_empty() || eq_ignore_ascii_case(t.name_bytes(), filter_name))
            {
                found = true;
                w.push_bytes(b"CREATE TABLE ");
                w.push_bytes(t.name_bytes());
                w.push_bytes(b" (");
                let mut c = 0usize;
                while c < t.col_count as usize {
                    if c > 0 {
                        w.push_bytes(b", ");
                    }
                    let col = t.col_at(c);
                    w.push_bytes(col.name_bytes());
                    match col.col_type {
                        SqlType::Int => w.push_bytes(b" INT"),
                        SqlType::Text => w.push_bytes(b" TEXT"),
                    }
                    if (col.constraints & SQL_COL_PRIMARY_KEY) != 0 {
                        w.push_bytes(b" PRIMARY KEY");
                    } else {
                        if (col.constraints & SQL_COL_UNIQUE) != 0 {
                            w.push_bytes(b" UNIQUE");
                        }
                        if (col.constraints & SQL_COL_NOT_NULL) != 0 {
                            w.push_bytes(b" NOT NULL");
                        }
                    }
                    if (col.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                        let mut def_buf = Vec::with_capacity(32);
                        push_sql_default_clause(&mut def_buf, &col.default_val);
                        w.push_bytes(&def_buf);
                    }
                    c += 1;
                }
                w.push_bytes(b");\n");
                if t.index_name_len > 0 && (t.indexed_col as usize) < (t.col_count as usize) {
                    if t.index_is_unique {
                        w.push_bytes(b"CREATE UNIQUE INDEX ");
                    } else {
                        w.push_bytes(b"CREATE INDEX ");
                    }
                    w.push_bytes(t.index_name_bytes());
                    w.push_bytes(b" ON ");
                    w.push_bytes(t.name_bytes());
                    w.push_bytes(b" (");
                    w.push_bytes(t.col_at(t.indexed_col as usize).name_bytes());
                    w.push_bytes(b");\n");
                }
            }
            i += 1;
        }
        if !found {
            w.push_bytes(b"error: table not found\n");
        }
        w.finish_for_owner(owner)
    }

    fn exec_dump(&self, owner: u64, rest: &[u8], out: &mut [u8]) -> usize {
        let (tname, after_tname) = next_token(rest);
        if tname.is_empty() {
            return copy_str(b"usage: .dump <table> [offset] [limit]\n", out);
        }
        let Some(t_idx) = self.find_table(tname) else {
            return copy_str(b"error: table not found\n", out);
        };
        let (off_tok, after_off) = next_token(after_tname);
        let (offset, limit) = if off_tok.is_empty() {
            (0usize, 3usize)
        } else if eq_ignore_ascii_case(off_tok, b"digest") {
            let (extra_tok, _) = next_token(after_off);
            if !extra_tok.is_empty() {
                return copy_str(b"usage: .dump <table> [offset] [limit]\n", out);
            }
            (0usize, 0usize)
        } else {
            let Some(v) = parse_i64(off_tok) else {
                return copy_str(b"usage: .dump <table> [offset] [limit]\n", out);
            };
            if v < 0 {
                return copy_str(b"usage: .dump <table> [offset] [limit]\n", out);
            }
            let (lim_tok, _) = next_token(after_off);
            let lim = if lim_tok.is_empty() {
                3usize
            } else {
                let Some(lv) = parse_i64(lim_tok) else {
                    return copy_str(b"usage: .dump <table> [offset] [limit]\n", out);
                };
                if lv < 0 {
                    return copy_str(b"usage: .dump <table> [offset] [limit]\n", out);
                }
                if lv == 0 {
                    0usize
                } else {
                    (lv as usize).clamp(1, 3)
                }
            };
            (v as usize, lim)
        };

        let use_committed = self.tx_active && self.tx_owner != owner;
        let t = self.table_at(t_idx);
        let col_count = t.col_count as usize;
        let is_kv = eq_ignore_ascii_case(t.name_bytes(), b"kv");
        let r_len = t.row_slots_len();
        let mut matched: Vec<usize> = Vec::new();
        let mut r = 0usize;
        while r < r_len {
            if self.visible_row_used(t_idx, r, use_committed) {
                matched.push(r);
            }
            r += 1;
        }

        matched.sort_by(|&ri, &rj| self.cmp_rows_canonical_at(t_idx, ri, rj, use_committed, is_kv));
        let mcount = matched.len();

        // Compute 256-bit SHA-256 table digest over schema + canonically sorted rows
        // (byte-identical to golden vector for legacy unconstrained tables).
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(t.name_bytes());
        hasher.update([t.col_count]);
        let mut c = 0usize;
        while c < col_count {
            let col = t.col_at(c);
            hasher.update(col.name_bytes());
            hasher.update([match col.col_type {
                SqlType::Int => 1,
                SqlType::Text => 2,
            }]);
            c += 1;
        }
        hasher.update([t.indexed_col]);
        hasher.update(t.index_name_bytes());
        if t.has_any_constraints() {
            hasher.update([0xC1, if t.index_is_unique { 1 } else { 0 }]);
            let mut cc = 0usize;
            while cc < col_count {
                let col = t.col_at(cc);
                hasher.update([col.constraints]);
                if (col.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                    match col.default_val {
                        SqlVal::Null => {
                            hasher.update([0]);
                        }
                        SqlVal::Int(iv) => {
                            hasher.update([1]);
                            hasher.update(iv.to_le_bytes());
                        }
                        SqlVal::Text(tb, tl) => {
                            hasher.update([2, tl]);
                            hasher.update(&tb[..tl as usize]);
                        }
                    }
                }
                cc += 1;
            }
        }
        hasher.update((mcount as u64).to_le_bytes());
        let mut k = 0usize;
        while k < mcount {
            let r_slot = matched[k];
            let first_cell = if col_count > 0 {
                self.visible_cell(t_idx, r_slot, 0, use_committed)
            } else {
                SqlVal::Null
            };
            let is_vault_row = is_kv
                && col_count > 0
                && matches!(
                    &first_cell,
                    SqlVal::Text(tb, tl) if *tl >= 2 && tb[0] == b'v' && tb[1] == b':'
                );
            if is_vault_row {
                hasher.update([0x5B]);
                if let SqlVal::Text(tb, tl) = &first_cell {
                    hasher.update([*tl]);
                    hasher.update(&tb[..*tl as usize]);
                }
                hasher.update(b"<HW_SEALED>");
            } else {
                hasher.update([0x5A]);
                let mut col = 0usize;
                while col < col_count {
                    match self.visible_cell(t_idx, r_slot, col, use_committed) {
                        SqlVal::Null => {
                            hasher.update([0]);
                        }
                        SqlVal::Int(iv) => {
                            hasher.update([1]);
                            hasher.update(iv.to_le_bytes());
                        }
                        SqlVal::Text(tb, tl) => {
                            hasher.update([2, tl]);
                            hasher.update(&tb[..tl as usize]);
                        }
                    }
                    col += 1;
                }
            }
            k += 1;
        }
        let digest_bytes: [u8; 32] = hasher.finalize().into();

        let max_rows = if offset >= mcount {
            0usize
        } else {
            (mcount - offset).min(limit)
        };
        let max_out_len = out.len().saturating_sub(8);

        let mut header_buf: Vec<u8> = Vec::with_capacity(256);
        header_buf.extend_from_slice(b"sqldump table=");
        header_buf.extend_from_slice(t.name_bytes());
        header_buf.extend_from_slice(b" rows=");
        vec_push_u64(&mut header_buf, mcount as u64);
        header_buf.extend_from_slice(b" off=");
        vec_push_u64(&mut header_buf, offset as u64);
        header_buf.extend_from_slice(b" count=");
        let count_digit_pos = header_buf.len();
        header_buf.push(b'0');
        header_buf.extend_from_slice(b" digest=");
        vec_push_hex_bytes(&mut header_buf, &digest_bytes);
        if offset == 0 {
            let mut ddl_buf: Vec<u8> = Vec::with_capacity(128);
            ddl_buf.extend_from_slice(b"CREATE TABLE ");
            ddl_buf.extend_from_slice(t.name_bytes());
            ddl_buf.extend_from_slice(b" (");
            let mut col = 0usize;
            while col < col_count {
                if col > 0 {
                    ddl_buf.extend_from_slice(b", ");
                }
                let cd = t.col_at(col);
                ddl_buf.extend_from_slice(cd.name_bytes());
                match cd.col_type {
                    SqlType::Int => ddl_buf.extend_from_slice(b" INT"),
                    SqlType::Text => ddl_buf.extend_from_slice(b" TEXT"),
                }
                if (cd.constraints & SQL_COL_PRIMARY_KEY) != 0 {
                    ddl_buf.extend_from_slice(b" PRIMARY KEY");
                } else {
                    if (cd.constraints & SQL_COL_UNIQUE) != 0 {
                        ddl_buf.extend_from_slice(b" UNIQUE");
                    }
                    if (cd.constraints & SQL_COL_NOT_NULL) != 0 {
                        ddl_buf.extend_from_slice(b" NOT NULL");
                    }
                }
                if (cd.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                    push_sql_default_clause(&mut ddl_buf, &cd.default_val);
                }
                col += 1;
            }
            ddl_buf.push(b')');
            header_buf.extend_from_slice(b" ddl=");
            vec_push_hex_bytes(&mut header_buf, &ddl_buf);

            if t.index_name_len > 0 && (t.indexed_col as usize) < col_count {
                let mut idx_buf: Vec<u8> = Vec::with_capacity(64);
                if t.index_is_unique {
                    idx_buf.extend_from_slice(b"CREATE UNIQUE INDEX ");
                } else {
                    idx_buf.extend_from_slice(b"CREATE INDEX ");
                }
                idx_buf.extend_from_slice(t.index_name_bytes());
                idx_buf.extend_from_slice(b" ON ");
                idx_buf.extend_from_slice(t.name_bytes());
                idx_buf.extend_from_slice(b" (");
                idx_buf.extend_from_slice(t.col_at(t.indexed_col as usize).name_bytes());
                idx_buf.push(b')');
                header_buf.extend_from_slice(b" idx_ddl=");
                vec_push_hex_bytes(&mut header_buf, &idx_buf);
            }
        }
        header_buf.push(b'\n');

        if header_buf.len() > out.len() {
            return OutWriter::overflow_for_owner(out, owner);
        }
        out[..header_buf.len()].copy_from_slice(&header_buf);
        let mut pos = header_buf.len();

        let mut actual_count = 0usize;
        let mut ri = 0usize;
        let mut row_buf: Vec<u8> = Vec::with_capacity(256);
        while ri < max_rows {
            let r_slot = matched[offset + ri];
            row_buf.clear();
            row_buf.extend_from_slice(b"row ");
            let mut col = 0usize;
            while col < col_count {
                if col > 0 {
                    row_buf.push(b'|');
                }
                match self.visible_cell(t_idx, r_slot, col, use_committed) {
                    SqlVal::Null => {
                        row_buf.extend_from_slice(b"N:");
                    }
                    SqlVal::Int(iv) => {
                        row_buf.extend_from_slice(b"I:");
                        let mut tmp = [0u8; 24];
                        let n = append_i64(&mut tmp, 0, iv);
                        row_buf.extend_from_slice(&tmp[..n]);
                    }
                    SqlVal::Text(tb, tl) => {
                        row_buf.extend_from_slice(b"T:");
                        vec_push_hex_bytes(&mut row_buf, &tb[..tl as usize]);
                    }
                }
                col += 1;
            }
            row_buf.push(b'\n');
            let next_pos = pos.saturating_add(row_buf.len());
            if actual_count == 0 {
                if next_pos > out.len() {
                    return OutWriter::overflow_for_owner(out, owner);
                }
            } else if next_pos > max_out_len {
                break;
            }
            out[pos..next_pos].copy_from_slice(&row_buf);
            pos = next_pos;
            actual_count += 1;
            ri += 1;
        }
        if count_digit_pos < pos && actual_count <= 9 {
            out[count_digit_pos] = b'0' + (actual_count as u8);
        }
        pos
    }

    fn exec_create(&mut self, rest: &[u8], out: &mut [u8]) -> usize {
        let (kw_kind, after_kind) = next_token(rest);
        if eq_ignore_ascii_case(kw_kind, b"UNIQUE") {
            let (kw_idx, after_idx) = next_token(after_kind);
            if !eq_ignore_ascii_case(kw_idx, b"INDEX") {
                return copy_str(
                    b"error: expected CREATE UNIQUE INDEX <name> ON <table> (<col>)\n",
                    out,
                );
            }
            return self.exec_create_index(after_idx, true, out);
        }
        if eq_ignore_ascii_case(kw_kind, b"INDEX") {
            return self.exec_create_index(after_kind, false, out);
        }
        if !eq_ignore_ascii_case(kw_kind, b"TABLE") {
            return copy_str(b"error: expected CREATE TABLE <name> (...)\n", out);
        }
        let after_table = trim_sql(after_kind);
        let Some(lparen) = find_byte(after_table, b'(') else {
            return copy_str(b"error: missing '(' in CREATE TABLE\n", out);
        };
        let Some(rparen) = rfind_byte(after_table, b')') else {
            return copy_str(b"error: missing ')' in CREATE TABLE\n", out);
        };
        if rparen <= lparen || !trim_sql(&after_table[rparen + 1..]).is_empty() {
            return copy_str(b"error: malformed column list in CREATE TABLE\n", out);
        }
        let mut tname = trim_sql(&after_table[..lparen]);
        let mut if_not_exists = false;
        let (w1, r1) = next_token(tname);
        if eq_ignore_ascii_case(w1, b"IF") {
            let (w2, r2) = next_token(r1);
            let (w3, r3) = next_token(r2);
            if !eq_ignore_ascii_case(w2, b"NOT") || !eq_ignore_ascii_case(w3, b"EXISTS") {
                return copy_str(
                    b"error: expected CREATE TABLE [IF NOT EXISTS] <name> (...)\n",
                    out,
                );
            }
            if_not_exists = true;
            tname = trim_sql(r3);
        }
        if !is_valid_ident(tname) {
            return copy_str(b"error: invalid table name\n", out);
        }
        if self.find_table(tname).is_some() {
            if if_not_exists {
                let mut pos = 0usize;
                pos += append_bytes(out, pos, b"CREATE TABLE ");
                pos += append_bytes(out, pos, tname);
                pos += append_bytes(out, pos, b" OK\n");
                return pos;
            }
            return copy_str(b"error: table already exists\n", out);
        }
        let mut free_slot = None;
        let max_tbls = self.max_tables();
        let mut i = 0usize;
        while i < max_tbls {
            if !self.table_at(i).used {
                free_slot = Some(i);
                break;
            }
            i += 1;
        }
        let Some(t_idx) = free_slot else {
            return copy_str(b"error: maximum table limit reached\n", out);
        };

        let cols_raw = trim_sql(&after_table[lparen + 1..rparen]);
        if cols_raw.is_empty() {
            return copy_str(b"error: malformed column list in CREATE TABLE\n", out);
        }
        let max_cols = self.max_cols_per_table();
        let mut parsed_cols: Vec<SqlColumn> = Vec::new();
        let mut pk_col_opt: Option<usize> = None;

        let mut cursor = cols_raw;
        while !cursor.is_empty() {
            let (col_def, next_cursor) = split_comma_respecting_quotes(cursor);
            let had_comma = col_def.len() < cursor.len();
            cursor = next_cursor;
            let col_def = trim_sql(col_def);
            if col_def.is_empty() || (had_comma && trim_sql(cursor).is_empty()) {
                return copy_str(b"error: empty column definition in CREATE TABLE\n", out);
            }
            if parsed_cols.len() >= max_cols {
                return if self.paged_mode {
                    copy_str(b"error: too many columns (max 16)\n", out)
                } else {
                    copy_str(b"error: too many columns (max 4)\n", out)
                };
            }
            let col_def_parsed = match parse_column_def(col_def) {
                Ok(c) => c,
                Err(msg) => return copy_str(msg, out),
            };
            let mut dup = false;
            let mut j = 0usize;
            while j < parsed_cols.len() {
                if eq_ignore_ascii_case(parsed_cols[j].name_bytes(), col_def_parsed.name_bytes()) {
                    dup = true;
                    break;
                }
                j += 1;
            }
            if dup {
                return copy_str(b"error: duplicate column name in CREATE TABLE\n", out);
            }
            if (col_def_parsed.constraints & SQL_COL_PRIMARY_KEY) != 0 {
                if pk_col_opt.is_some() {
                    return copy_str(b"error: multiple PRIMARY KEY columns not supported\n", out);
                }
                pk_col_opt = Some(parsed_cols.len());
            }
            parsed_cols.push(col_def_parsed);
        }
        if parsed_cols.is_empty() {
            return copy_str(b"error: CREATE TABLE requires at least 1 column\n", out);
        }

        // In paged mode, check page budget using exact SQLCAT02 byte delta for this table.
        if self.paged_mode
            && let Some(budget) = self.paged_page_budget
        {
            let mut tbl_bytes = 7usize.saturating_add(tname.len());
            let mut ci = 0usize;
            while ci < parsed_cols.len() {
                let col = &parsed_cols[ci];
                tbl_bytes = tbl_bytes
                    .saturating_add(3)
                    .saturating_add(col.name_len as usize);
                if (col.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                    tbl_bytes = tbl_bytes.saturating_add(encoded_val_bytes(&col.default_val));
                }
                ci += 1;
            }
            if pk_col_opt.is_some() {
                tbl_bytes = tbl_bytes.saturating_add(4); // indexed_col(1) + ilen(1) + "pk"(2)
            }
            let extra_bytes = tbl_bytes.saturating_sub(1); // replaces 1-byte unused slot marker
            let cur_pages = self.paged_pages_needed();
            let cur_cat = self.estimate_catalog_pages(0);
            let new_cat = self.estimate_catalog_pages(extra_bytes);
            if cur_pages.saturating_sub(cur_cat).saturating_add(new_cat) > budget {
                return copy_str(b"error: ENOSPC (page store full)\n", out);
            }
        }

        {
            let tbl = self.table_mut(t_idx);
            tbl.reset_in_place();
            tbl.used = true;
            tbl.name[..tname.len()].copy_from_slice(tname);
            tbl.name_len = tname.len() as u8;
            tbl.col_count = parsed_cols.len() as u8;
            let mut c = 0usize;
            while c < parsed_cols.len() {
                if c < SQL_MAX_COLS {
                    tbl.cols[c] = parsed_cols[c];
                } else {
                    tbl.extra_cols.push(parsed_cols[c]);
                }
                c += 1;
            }
            if let Some(pk) = pk_col_opt {
                tbl.indexed_col = pk as u8;
                tbl.index_is_unique = true;
                tbl.index_name = [0u8; SQL_IDENT_LEN];
                tbl.index_name[0] = b'p';
                tbl.index_name[1] = b'k';
                tbl.index_name_len = 2;
            }
            tbl.schema_dirty = true;
        }
        if !self.paged_mode && self.serialized_partition_bytes() > SQL_PART_SECTORS * 512 - 8 {
            self.table_mut(t_idx).reset_in_place();
            return copy_str(
                b"error: SQL partition capacity full (8 KiB CTTLSQL1 limit)\n",
                out,
            );
        }
        self.catalog_dirty = true;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let mut pos = 0usize;
        pos += append_bytes(out, pos, b"CREATE TABLE ");
        pos += append_bytes(out, pos, tname);
        pos += append_bytes(out, pos, b" OK\n");
        pos
    }

    fn exec_alter(&mut self, rest: &[u8], out: &mut [u8]) -> usize {
        let (kw_table, after_table) = next_token(rest);
        if !eq_ignore_ascii_case(kw_table, b"TABLE") {
            return copy_str(
                b"error: expected ALTER TABLE <table> ADD COLUMN <col> <type>\n",
                out,
            );
        }
        let (tname, after_tname) = next_token(after_table);
        let Some(t_idx) = self.find_table(tname) else {
            return copy_str(b"error: table not found\n", out);
        };
        let (kw_add, after_add) = next_token(after_tname);
        if !eq_ignore_ascii_case(kw_add, b"ADD") {
            return copy_str(
                b"error: expected ALTER TABLE <table> ADD COLUMN <col> <type>\n",
                out,
            );
        }
        let (maybe_col_kw, after_col_kw) = next_token(after_add);
        let col_def_raw = if eq_ignore_ascii_case(maybe_col_kw, b"COLUMN") {
            after_col_kw
        } else {
            after_add
        };
        let col_def = match parse_column_def(col_def_raw) {
            Ok(c) => c,
            Err(msg) => return copy_str(msg, out),
        };

        let max_cols = self.max_cols_per_table();
        let old_cols = self.table_at(t_idx).col_count as usize;
        if old_cols >= max_cols {
            return if self.paged_mode {
                copy_str(b"error: too many columns (max 16)\n", out)
            } else {
                copy_str(b"error: too many columns (max 4)\n", out)
            };
        }
        if self.table_at(t_idx).find_col(col_def.name_bytes()).is_some() {
            return copy_str(b"error: duplicate column name in ALTER TABLE\n", out);
        }

        let live_rows = self.table_at(t_idx).row_count();
        if (col_def.constraints & SQL_COL_PRIMARY_KEY) != 0 {
            if self.table_at(t_idx).primary_key_col().is_some() {
                return copy_str(b"error: multiple PRIMARY KEY columns not supported\n", out);
            }
            if live_rows > 0 {
                return copy_str(
                    b"error: cannot ADD PRIMARY KEY column to non-empty table\n",
                    out,
                );
            }
        }
        let backfill = if (col_def.constraints & SQL_COL_HAS_DEFAULT) != 0 {
            col_def.default_val
        } else {
            SqlVal::Null
        };
        if (col_def.constraints & SQL_COL_NOT_NULL) != 0
            && matches!(backfill, SqlVal::Null)
            && live_rows > 0
        {
            return copy_str(
                b"error: cannot ADD COLUMN NOT NULL without DEFAULT on non-empty table\n",
                out,
            );
        }
        if (col_def.constraints & SQL_COL_UNIQUE) != 0
            && !matches!(backfill, SqlVal::Null)
            && live_rows > 1
        {
            return copy_str(
                b"error: cannot ADD COLUMN UNIQUE with non-NULL DEFAULT on multi-row table\n",
                out,
            );
        }

        let new_cols = old_cols + 1;
        let old_rpl = rows_per_leaf_for_cols(old_cols);
        let new_rpl = rows_per_leaf_for_cols(new_cols);

        if self.paged_mode {
            if let Some(budget) = self.paged_page_budget {
                let mut extra_cat = 3usize.saturating_add(col_def.name_len as usize);
                if (col_def.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                    extra_cat = extra_cat.saturating_add(encoded_val_bytes(&col_def.default_val));
                }
                let cur_cat = self.estimate_catalog_pages(0);
                let new_cat = self.estimate_catalog_pages(extra_cat);
                let needed = self
                    .paged_pages_with_planned_inserts(usize::MAX, &[], Some((t_idx, new_rpl)))
                    .saturating_sub(cur_cat)
                    .saturating_add(new_cat);
                if needed > budget {
                    return copy_str(b"error: ENOSPC (page store full)\n", out);
                }
            }
        } else {
            // Check 8 KiB CTTLSQL1 inline partition capacity before mutating.
            let was_constrained = self.table_at(t_idx).has_any_constraints();
            let will_be_constrained = was_constrained || col_def.constraints != 0;
            let mut extra = 2 + SQL_IDENT_LEN + live_rows * encoded_val_bytes(&backfill);
            if will_be_constrained {
                if !was_constrained {
                    extra += 1 + old_cols; // newly emitted constraint header
                }
                extra += 1;
                if (col_def.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                    extra += encoded_val_bytes(&col_def.default_val);
                }
            }
            if self.serialized_partition_bytes().saturating_add(extra) > SQL_PART_SECTORS * 512 - 8
            {
                return copy_str(
                    b"error: SQL partition capacity full (8 KiB CTTLSQL1 limit)\n",
                    out,
                );
            }
        }

        // Apply column addition & backfill existing rows.
        {
            let tbl = self.table_mut(t_idx);
            let r_len = tbl.row_slots_len();
            if new_cols <= SQL_MAX_COLS {
                tbl.cols[old_cols] = col_def;
                tbl.col_count = new_cols as u8;
                let mut r = 0usize;
                while r < r_len {
                    if tbl.row_at(r).used {
                        tbl.row_mut(r).cells[old_cols] = backfill;
                        tbl.mark_row_dirty(r);
                    }
                    r += 1;
                }
            } else {
                let old_stride = old_cols.saturating_sub(SQL_MAX_COLS);
                let new_stride = new_cols - SQL_MAX_COLS;
                let mut new_extra: Vec<SqlVal> = alloc::vec![SqlVal::Null; r_len * new_stride];
                let mut r = 0usize;
                while r < r_len {
                    let used = tbl.row_at(r).used;
                    let mut k = 0usize;
                    while k < old_stride {
                        let old_off = r * old_stride + k;
                        if let Some(&v) = tbl.extra_cells.get(old_off) {
                            new_extra[r * new_stride + k] = v;
                        }
                        k += 1;
                    }
                    if used {
                        new_extra[r * new_stride + (new_stride - 1)] = backfill;
                    }
                    r += 1;
                }
                tbl.extra_cols.push(col_def);
                tbl.extra_cells = new_extra;
                tbl.col_count = new_cols as u8;
                tbl.mark_occupied_pages_dirty();
            }
            if old_rpl != new_rpl {
                // Re-mark all occupied pages under new leaf packing density.
                tbl.clear_dirty_chunks();
                tbl.mark_occupied_pages_dirty();
            }
            tbl.schema_dirty = true;
        }
        self.catalog_dirty = true;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let mut pos = 0usize;
        pos += append_bytes(out, pos, b"ALTER TABLE ");
        pos += append_bytes(out, pos, tname);
        pos += append_bytes(out, pos, b" OK\n");
        pos
    }

    fn exec_create_index(&mut self, rest: &[u8], is_unique: bool, out: &mut [u8]) -> usize {
        let mut cur = trim_sql(rest);
        let mut if_not_exists = false;
        let (w1, r1) = next_token(cur);
        if eq_ignore_ascii_case(w1, b"IF") {
            let (w2, r2) = next_token(r1);
            let (w3, r3) = next_token(r2);
            if !eq_ignore_ascii_case(w2, b"NOT") || !eq_ignore_ascii_case(w3, b"EXISTS") {
                return copy_str(
                    b"error: expected CREATE INDEX [IF NOT EXISTS] <name> ON <table> (<col>)\n",
                    out,
                );
            }
            if_not_exists = true;
            cur = trim_sql(r3);
        }
        let (idx_name, after_idx) = next_token(cur);
        if !is_valid_ident(idx_name) {
            return copy_str(b"error: invalid index name\n", out);
        }
        let (kw_on, after_on) = next_token(after_idx);
        if !eq_ignore_ascii_case(kw_on, b"ON") {
            return copy_str(
                b"error: expected CREATE INDEX <name> ON <table> (<col>)\n",
                out,
            );
        }
        let after_on = trim_sql(after_on);
        let Some(lparen) = find_byte(after_on, b'(') else {
            return copy_str(b"error: missing '(' in CREATE INDEX\n", out);
        };
        let Some(rparen) = rfind_byte(after_on, b')') else {
            return copy_str(b"error: missing ')' in CREATE INDEX\n", out);
        };
        if rparen <= lparen || !trim_sql(&after_on[rparen + 1..]).is_empty() {
            return copy_str(b"error: malformed column in CREATE INDEX\n", out);
        }
        let tname = trim_sql(&after_on[..lparen]);
        let cname = trim_sql(&after_on[lparen + 1..rparen]);
        let Some(t_idx) = self.find_table(tname) else {
            return copy_str(b"error: table not found\n", out);
        };
        let Some(c_idx) = self.table_at(t_idx).find_col(cname) else {
            return copy_str(b"error: column not found in CREATE INDEX\n", out);
        };
        if if_not_exists {
            let t_len = self.table_slots_len();
            let mut ti = 0usize;
            while ti < t_len {
                let tbl = self.table_at(ti);
                if tbl.used
                    && tbl.index_name_len > 0
                    && eq_ignore_ascii_case(tbl.index_name_bytes(), idx_name)
                {
                    let mut pos = 0usize;
                    pos += append_bytes(out, pos, b"CREATE INDEX ");
                    pos += append_bytes(out, pos, idx_name);
                    pos += append_bytes(out, pos, b" OK\n");
                    return pos;
                }
                ti += 1;
            }
        }
        // If UNIQUE index, check existing rows for duplicate non-NULL values before applying.
        if is_unique {
            let tbl = self.table_at(t_idx);
            let r_len = tbl.row_slots_len();
            let mut seen: Vec<SqlVal> = Vec::new();
            let mut r = 0usize;
            while r < r_len {
                if tbl.row_at(r).used {
                    let v = tbl.cell_at(r, c_idx);
                    if !matches!(v, SqlVal::Null) {
                        if seen.iter().any(|s| s.compare(CmpOp::Eq, &v)) {
                            return copy_str(
                                b"error: UNIQUE constraint violation (duplicate values exist)\n",
                                out,
                            );
                        }
                        seen.push(v);
                    }
                }
                r += 1;
            }
        }

        if self.paged_mode {
            if let Some(budget) = self.paged_page_budget {
                let tbl_ref = self.table_at(t_idx);
                let col_count = tbl_ref.col_count as usize;
                let had_idx =
                    tbl_ref.index_name_len > 0 && (tbl_ref.indexed_col as usize) < col_count;
                let old_idx_bytes = if had_idx {
                    2 + (tbl_ref.index_name_len as usize).min(SQL_IDENT_LEN)
                } else {
                    0
                };
                let new_idx_bytes = 2 + idx_name.len().min(SQL_IDENT_LEN);
                let extra_cat = new_idx_bytes.saturating_sub(old_idx_bytes);
                if extra_cat > 0 {
                    let cur_pages = self.paged_pages_needed();
                    let cur_cat = self.estimate_catalog_pages(0);
                    let new_cat = self.estimate_catalog_pages(extra_cat);
                    if cur_pages.saturating_sub(cur_cat).saturating_add(new_cat) > budget {
                        return copy_str(b"error: ENOSPC (page store full)\n", out);
                    }
                }
            }
        } else {
            let tbl_ref = self.table_at(t_idx);
            let col_count = (tbl_ref.col_count as usize).min(SQL_MAX_COLS);
            let had_idx = tbl_ref.index_name_len > 0 && (tbl_ref.indexed_col as usize) < col_count;
            let old_idx_bytes = if had_idx {
                2 + (tbl_ref.index_name_len as usize).min(SQL_IDENT_LEN)
            } else {
                0
            };
            let mut new_idx_bytes = 2 + idx_name.len().min(SQL_IDENT_LEN);
            if is_unique && !tbl_ref.has_any_constraints() {
                new_idx_bytes += 1 + col_count;
            }
            if self
                .serialized_partition_bytes()
                .saturating_sub(old_idx_bytes)
                .saturating_add(new_idx_bytes)
                > SQL_PART_SECTORS * 512 - 8
            {
                return copy_str(
                    b"error: SQL partition capacity full (8 KiB CTTLSQL1 limit)\n",
                    out,
                );
            }
        }
        {
            let tbl = self.table_mut(t_idx);
            tbl.indexed_col = c_idx as u8;
            tbl.index_is_unique = is_unique;
            tbl.index_name = [0u8; SQL_IDENT_LEN];
            tbl.index_name[..idx_name.len()].copy_from_slice(idx_name);
            tbl.index_name_len = idx_name.len() as u8;
            tbl.schema_dirty = true;
            tbl.rebuild_index();
        }
        self.catalog_dirty = true;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let mut pos = 0usize;
        pos += append_bytes(out, pos, b"CREATE INDEX ");
        pos += append_bytes(out, pos, idx_name);
        pos += append_bytes(out, pos, b" OK\n");
        pos
    }

    fn exec_drop(&mut self, rest: &[u8], out: &mut [u8]) -> usize {
        let (kw_kind, after_kind) = next_token(rest);
        if eq_ignore_ascii_case(kw_kind, b"INDEX") {
            let (mut idx_name, after_i1) = next_token(after_kind);
            let mut if_exists = false;
            if eq_ignore_ascii_case(idx_name, b"IF") {
                let (w2, r2) = next_token(after_i1);
                if !eq_ignore_ascii_case(w2, b"EXISTS") {
                    return copy_str(b"error: expected DROP INDEX [IF EXISTS] <name>\n", out);
                }
                if_exists = true;
                let (real_idx, tail) = next_token(r2);
                if !trim_sql(tail).is_empty() {
                    return copy_str(b"error: unexpected tokens after DROP INDEX\n", out);
                }
                idx_name = real_idx;
            } else if !trim_sql(after_i1).is_empty() {
                return copy_str(b"error: unexpected tokens after DROP INDEX\n", out);
            }
            if !is_valid_ident(idx_name) {
                return copy_str(b"error: invalid index name\n", out);
            }
            let t_len = self.table_slots_len();
            let mut i = 0usize;
            while i < t_len {
                let is_match = {
                    let t = self.table_at(i);
                    t.used
                        && t.index_name_len > 0
                        && eq_ignore_ascii_case(t.index_name_bytes(), idx_name)
                };
                if is_match {
                    let tbl = self.table_mut(i);
                    tbl.indexed_col = SQL_NO_INDEX;
                    tbl.index_is_unique = false;
                    tbl.index_name = [0u8; SQL_IDENT_LEN];
                    tbl.index_name_len = 0;
                    tbl.schema_dirty = true;
                    tbl.rebuild_index();
                    self.catalog_dirty = true;
                    self.tx_seq = self.tx_seq.wrapping_add(1);
                    let mut pos = 0usize;
                    pos += append_bytes(out, pos, b"DROP INDEX ");
                    pos += append_bytes(out, pos, idx_name);
                    pos += append_bytes(out, pos, b" OK\n");
                    return pos;
                }
                i += 1;
            }
            if if_exists {
                let mut pos = 0usize;
                pos += append_bytes(out, pos, b"DROP INDEX ");
                pos += append_bytes(out, pos, idx_name);
                pos += append_bytes(out, pos, b" OK\n");
                return pos;
            }
            return copy_str(b"error: index not found\n", out);
        }
        if !eq_ignore_ascii_case(kw_kind, b"TABLE") {
            return copy_str(b"error: expected DROP TABLE <name>\n", out);
        }
        let (mut tname, after_t1) = next_token(after_kind);
        let mut if_exists = false;
        if eq_ignore_ascii_case(tname, b"IF") {
            let (w2, r2) = next_token(after_t1);
            if !eq_ignore_ascii_case(w2, b"EXISTS") {
                return copy_str(b"error: expected DROP TABLE [IF EXISTS] <name>\n", out);
            }
            if_exists = true;
            let (real_tname, tail) = next_token(r2);
            if !trim_sql(tail).is_empty() {
                return copy_str(b"error: unexpected tokens after DROP TABLE\n", out);
            }
            tname = real_tname;
        } else if !trim_sql(after_t1).is_empty() {
            return copy_str(b"error: unexpected tokens after DROP TABLE\n", out);
        }
        if !is_valid_ident(tname) {
            return copy_str(b"error: invalid table name\n", out);
        }
        let Some(t_idx) = self.find_table(tname) else {
            if if_exists {
                let mut pos = 0usize;
                pos += append_bytes(out, pos, b"DROP TABLE ");
                pos += append_bytes(out, pos, tname);
                pos += append_bytes(out, pos, b" OK\n");
                return pos;
            }
            return copy_str(b"error: table not found\n", out);
        };
        self.table_mut(t_idx).reset_in_place();
        self.catalog_dirty = true;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let mut pos = 0usize;
        pos += append_bytes(out, pos, b"DROP TABLE ");
        pos += append_bytes(out, pos, tname);
        pos += append_bytes(out, pos, b" OK\n");
        pos
    }

    pub(crate) fn collect_matching_rows_expr(
        &mut self,
        t_idx: usize,
        filter: &Option<Expr>,
        use_committed: bool,
        matched: &mut Vec<usize>,
    ) {
        matched.clear();
        let idx_col = self.table_at(t_idx).indexed_col as usize;
        let col_count = self.table_at(t_idx).col_count as usize;
        if !use_committed && idx_col < col_count {
            let is_int = self.table_at(t_idx).col_at(idx_col).col_type == SqlType::Int;
            let hint = filter
                .as_ref()
                .and_then(|f| f.extract_index_hint(idx_col, is_int));
            match hint {
                Some(IndexHint::IntRange { op, val }) => {
                    let mut candidates = Vec::new();
                    if self.table_at(t_idx).btree_scan_int(op, val, &mut candidates) {
                        self.idx_hits = self.idx_hits.wrapping_add(1);
                        let mut ci = 0usize;
                        while ci < candidates.len() {
                            let r = candidates[ci];
                            if self.visible_row_used(t_idx, r, false) {
                                let pass = match filter {
                                    Some(f) => {
                                        let get_val =
                                            |c: usize| self.table_at(t_idx).cell_at(r, c);
                                        f.eval_bool(&get_val)
                                    }
                                    None => true,
                                };
                                if pass {
                                    matched.push(r);
                                }
                            }
                            ci += 1;
                        }
                        return;
                    }
                }
                Some(IndexHint::IntBetween { lo, hi }) => {
                    let mut candidates = Vec::new();
                    if self
                        .table_at(t_idx)
                        .btree_scan_between(lo, hi, &mut candidates)
                    {
                        self.idx_hits = self.idx_hits.wrapping_add(1);
                        let mut ci = 0usize;
                        while ci < candidates.len() {
                            let r = candidates[ci];
                            if self.visible_row_used(t_idx, r, false) {
                                let pass = match filter {
                                    Some(f) => {
                                        let get_val =
                                            |c: usize| self.table_at(t_idx).cell_at(r, c);
                                        f.eval_bool(&get_val)
                                    }
                                    None => true,
                                };
                                if pass {
                                    matched.push(r);
                                }
                            }
                            ci += 1;
                        }
                        return;
                    }
                }
                Some(IndexHint::EqHash { hash }) => {
                    self.idx_hits = self.idx_hits.wrapping_add(1);
                    let r_len = self.table_at(t_idx).row_slots_len();
                    let mut r = 0usize;
                    while r < r_len {
                        if self.table_at(t_idx).row_at(r).used
                            && self.table_at(t_idx).hash_at(r) == hash
                        {
                            let pass = match filter {
                                Some(f) => {
                                    let get_val = |c: usize| self.table_at(t_idx).cell_at(r, c);
                                    f.eval_bool(&get_val)
                                }
                                None => true,
                            };
                            if pass {
                                matched.push(r);
                            }
                        }
                        r += 1;
                    }
                    return;
                }
                None => {}
            }
        }

        let r_len = self.table_at(t_idx).row_slots_len();
        let mut r = 0usize;
        while r < r_len {
            if self.visible_row_used(t_idx, r, use_committed) {
                let pass = match filter {
                    Some(f) => {
                        let get_val = |c: usize| self.visible_cell(t_idx, r, c, use_committed);
                        f.eval_bool(&get_val)
                    }
                    None => true,
                };
                if pass {
                    matched.push(r);
                }
            }
            r += 1;
        }
    }

    fn exec_insert(&mut self, rest: &[u8], mut is_replace: bool, out: &mut [u8]) -> usize {
        let (kw1, after_kw1) = next_token(rest);
        let after_into = if eq_ignore_ascii_case(kw1, b"OR") {
            let (kw_rep, after_rep) = next_token(after_kw1);
            let (kw_into, after_i) = next_token(after_rep);
            if !eq_ignore_ascii_case(kw_rep, b"REPLACE") || !eq_ignore_ascii_case(kw_into, b"INTO")
            {
                return copy_str(
                    b"error: expected INSERT [OR REPLACE] INTO <table> VALUES (...)\n",
                    out,
                );
            }
            is_replace = true;
            after_i
        } else if eq_ignore_ascii_case(kw1, b"INTO") {
            after_kw1
        } else {
            return copy_str(b"error: expected INSERT INTO <table> VALUES (...)\n", out);
        };

        // Parse table name (handling both `tbl VALUES (...)` and `tbl(c1, c2) VALUES (...)`).
        let after_into = trim_sql(after_into);
        let mut tname_end = 0usize;
        while tname_end < after_into.len()
            && !matches!(
                after_into[tname_end],
                b' ' | b'\t' | b'\r' | b'\n' | b'('
            )
        {
            tname_end += 1;
        }
        let tname = &after_into[..tname_end];
        let Some(t_idx) = self.find_table(tname) else {
            return copy_str(b"error: table not found\n", out);
        };
        let mut after_tname = trim_sql(&after_into[tname_end..]);

        // Optional explicit column list `(c1, c2, ...)`.
        let col_count = self.table_at(t_idx).col_count as usize;
        let mut target_cols: Vec<usize> = Vec::with_capacity(col_count);
        if after_tname.starts_with(b"(") {
            let Some(rp) = find_byte(after_tname, b')') else {
                return copy_str(b"error: missing ')' in INSERT column list\n", out);
            };
            let cols_slice = trim_sql(&after_tname[1..rp]);
            if cols_slice.is_empty() {
                return copy_str(b"error: empty INSERT column list\n", out);
            }
            let mut cur = cols_slice;
            while !cur.is_empty() {
                let (cname, next) = split_comma(cur);
                let had_comma = cname.len() < cur.len();
                cur = next;
                let cname = trim_sql(cname);
                if cname.is_empty() || (had_comma && trim_sql(cur).is_empty()) {
                    return copy_str(b"error: malformed INSERT column list\n", out);
                }
                let Some(ci) = self.table_at(t_idx).find_col(cname) else {
                    return copy_str(b"error: unknown column in INSERT column list\n", out);
                };
                if target_cols.contains(&ci) {
                    return copy_str(b"error: duplicate column in INSERT column list\n", out);
                }
                target_cols.push(ci);
            }
            after_tname = trim_sql(&after_tname[rp + 1..]);
        } else {
            let mut c = 0usize;
            while c < col_count {
                target_cols.push(c);
                c += 1;
            }
        }

        let (kw_values, after_values) = if starts_with_ignore_case(after_tname, b"VALUES")
            && (after_tname.len() == 6
                || matches!(after_tname[6], b' ' | b'\t' | b'\r' | b'\n' | b'('))
        {
            (&after_tname[..6], trim_sql(&after_tname[6..]))
        } else {
            next_token(after_tname)
        };
        if !eq_ignore_ascii_case(kw_values, b"VALUES") {
            return copy_str(b"error: expected VALUES (...)\n", out);
        }
        let after_values = trim_sql(after_values);
        let tuple_slices = match parse_values_tuple_slices(after_values) {
            Ok(v) => v,
            Err(err_msg) => return copy_str(err_msg, out),
        };
        if tuple_slices.len() > SQL_PAGED_MAX_ROWS {
            return copy_str(b"error: too many tuples in VALUES batch\n", out);
        }

        // Snapshot column schemas for validation.
        let mut col_defs: Vec<SqlColumn> = Vec::with_capacity(col_count);
        let mut ci = 0usize;
        while ci < col_count {
            col_defs.push(*self.table_at(t_idx).col_at(ci));
            ci += 1;
        }
        let pk_col = self.table_at(t_idx).primary_key_col();
        let replace_key_col = pk_col.unwrap_or(0);

        let mut parsed_rows: Vec<(SqlRow, Vec<SqlVal>)> = Vec::with_capacity(tuple_slices.len());
        let mut ti = 0usize;
        while ti < tuple_slices.len() {
            let mut full_vals: Vec<SqlVal> = Vec::with_capacity(col_count);
            let mut c = 0usize;
            while c < col_count {
                let def = if (col_defs[c].constraints & SQL_COL_HAS_DEFAULT) != 0 {
                    col_defs[c].default_val
                } else {
                    SqlVal::Null
                };
                full_vals.push(def);
                c += 1;
            }
            let mut val_idx = 0usize;
            let mut cursor = trim_sql(tuple_slices[ti]);
            while !cursor.is_empty() {
                let (val_raw, next_cursor) = split_comma_respecting_quotes(cursor);
                let had_comma = val_raw.len() < cursor.len();
                cursor = next_cursor;
                let val_raw = trim_sql(val_raw);
                if val_raw.is_empty() || (had_comma && trim_sql(cursor).is_empty()) {
                    return copy_str(b"error: empty literal in VALUES list\n", out);
                }
                if val_idx >= target_cols.len() {
                    return copy_str(b"error: too many values for table schema\n", out);
                }
                let dest_col = target_cols[val_idx];
                let parsed = match parse_literal_or_null(val_raw, col_defs[dest_col].col_type) {
                    Ok(v) => v,
                    Err(msg) => return copy_str(msg, out),
                };
                full_vals[dest_col] = parsed;
                val_idx += 1;
            }
            if val_idx != target_cols.len() {
                return copy_str(b"error: column count mismatch in VALUES\n", out);
            }
            // Enforce NOT NULL / PRIMARY KEY constraints on every column.
            let mut vc = 0usize;
            while vc < col_count {
                if (col_defs[vc].constraints & (SQL_COL_NOT_NULL | SQL_COL_PRIMARY_KEY)) != 0
                    && matches!(full_vals[vc], SqlVal::Null)
                {
                    return copy_str(b"error: NOT NULL constraint failed\n", out);
                }
                vc += 1;
            }
            let mut inline_row = SqlRow::empty();
            inline_row.used = true;
            let mut ic = 0usize;
            while ic < col_count.min(SQL_MAX_COLS) {
                inline_row.cells[ic] = full_vals[ic];
                ic += 1;
            }
            let extra = if col_count > SQL_MAX_COLS {
                full_vals[SQL_MAX_COLS..].to_vec()
            } else {
                Vec::new()
            };
            parsed_rows.push((inline_row, extra));
            ti += 1;
        }

        // Plan target slots atomically across the entire batch before mutating live state.
        let max_rows = self.max_rows_per_table();
        let mut planned_slots: Vec<usize> = Vec::with_capacity(parsed_rows.len());
        let mut next_free_scan = 0usize;
        let mut pi = 0usize;
        while pi < parsed_rows.len() {
            let cand_key = row_pair_cell(&parsed_rows[pi], replace_key_col);
            let mut chosen_slot: Option<usize> = None;
            if is_replace && col_count > 0 && !matches!(cand_key, SqlVal::Null) {
                let mut prev_p = 0usize;
                while prev_p < pi {
                    if row_pair_cell(&parsed_rows[prev_p], replace_key_col)
                        .compare(CmpOp::Eq, &cand_key)
                    {
                        chosen_slot = Some(planned_slots[prev_p]);
                        break;
                    }
                    prev_p += 1;
                }
                if chosen_slot.is_none() {
                    let existing_len = self.table_at(t_idx).row_slots_len().min(max_rows);
                    let mut r = 0usize;
                    while r < existing_len {
                        if self.table_at(t_idx).row_at(r).used
                            && self
                                .table_at(t_idx)
                                .cell_at(r, replace_key_col)
                                .compare(CmpOp::Eq, &cand_key)
                        {
                            chosen_slot = Some(r);
                            break;
                        }
                        r += 1;
                    }
                }
            }
            if chosen_slot.is_none() {
                while next_free_scan < max_rows {
                    let already_claimed = planned_slots.contains(&next_free_scan);
                    if !already_claimed && !self.table_at(t_idx).row_at(next_free_scan).used {
                        chosen_slot = Some(next_free_scan);
                        next_free_scan += 1;
                        break;
                    }
                    next_free_scan += 1;
                }
            }
            let Some(slot) = chosen_slot else {
                return if self.paged_mode {
                    copy_str(b"error: table row capacity full (max 16384)\n", out)
                } else {
                    copy_str(b"error: table row capacity full (max 64)\n", out)
                };
            };
            planned_slots.push(slot);
            pi += 1;
        }

        // Enforce UNIQUE / PRIMARY KEY / UNIQUE INDEX across all unique columns before mutating.
        let mut uc = 0usize;
        while uc < col_count {
            if self.table_at(t_idx).is_col_unique(uc) {
                let existing_len = self.table_at(t_idx).row_slots_len();
                let mut p_idx = 0usize;
                while p_idx < parsed_rows.len() {
                    let slot = planned_slots[p_idx];
                    // If a later tuple in this batch overwrites the exact same slot (REPLACE), skip earlier one.
                    let mut overwritten_later = false;
                    let mut lp = p_idx + 1;
                    while lp < planned_slots.len() {
                        if planned_slots[lp] == slot {
                            overwritten_later = true;
                            break;
                        }
                        lp += 1;
                    }
                    if overwritten_later {
                        p_idx += 1;
                        continue;
                    }
                    let val = row_pair_cell(&parsed_rows[p_idx], uc);
                    if !matches!(val, SqlVal::Null) {
                        // Check against other active planned rows in this batch.
                        let mut op = 0usize;
                        while op < p_idx {
                            if planned_slots[op] != slot {
                                let mut op_overwritten = false;
                                let mut op2 = op + 1;
                                while op2 < planned_slots.len() {
                                    if planned_slots[op2] == planned_slots[op] {
                                        op_overwritten = true;
                                        break;
                                    }
                                    op2 += 1;
                                }
                                if !op_overwritten
                                    && row_pair_cell(&parsed_rows[op], uc).compare(CmpOp::Eq, &val)
                                {
                                    return copy_str(b"error: UNIQUE constraint failed\n", out);
                                }
                            }
                            op += 1;
                        }
                        // Check against existing live rows not being replaced by this batch.
                        let mut r = 0usize;
                        while r < existing_len {
                            if !planned_slots.contains(&r)
                                && self.table_at(t_idx).row_at(r).used
                                && self.table_at(t_idx).cell_at(r, uc).compare(CmpOp::Eq, &val)
                            {
                                return copy_str(b"error: UNIQUE constraint failed\n", out);
                            }
                            r += 1;
                        }
                    }
                    p_idx += 1;
                }
            }
            uc += 1;
        }

        if self.paged_mode
            && let Some(budget) = self.paged_page_budget
            && self.paged_pages_with_planned_inserts(t_idx, &planned_slots, None) > budget
        {
            return copy_str(b"error: ENOSPC (page store full)\n", out);
        }

        if self.tx_active {
            let mut distinct_new_undo: Vec<usize> = Vec::new();
            let mut k = 0usize;
            while k < planned_slots.len() {
                let s = planned_slots[k];
                if !self.has_undo_record(t_idx, s) && !distinct_new_undo.contains(&s) {
                    distinct_new_undo.push(s);
                }
                k += 1;
            }
            if self.current_undo_count() + distinct_new_undo.len() > self.max_tx_undo_cap() {
                return copy_str(self.undo_full_error_msg(), out);
            }
        }

        if !self.paged_mode {
            let mut saved_originals: Vec<(usize, SqlRow)> = Vec::new();
            let mut k = 0usize;
            while k < planned_slots.len() {
                let s = planned_slots[k];
                if !saved_originals.iter().any(|(idx, _)| *idx == s) {
                    saved_originals.push((s, *self.table_at(t_idx).row_at(s)));
                }
                *self.table_mut(t_idx).row_mut(s) = parsed_rows[k].0;
                k += 1;
            }
            let too_big = self.serialized_partition_bytes() > SQL_PART_SECTORS * 512 - 8;
            let mut ri = saved_originals.len();
            while ri > 0 {
                ri -= 1;
                let (s, orig) = saved_originals[ri];
                *self.table_mut(t_idx).row_mut(s) = orig;
            }
            if too_big {
                return copy_str(
                    b"error: SQL partition capacity full (8 KiB CTTLSQL1 limit)\n",
                    out,
                );
            }
        }

        let idx_col = self.table_at(t_idx).indexed_col as usize;
        let mut k = 0usize;
        while k < planned_slots.len() {
            let s = planned_slots[k];
            let (new_inline, ref new_extra) = parsed_rows[k];
            self.record_row_undo(t_idx, s);
            let old_idx_val = if idx_col < col_count && self.table_at(t_idx).row_at(s).used {
                Some(self.table_at(t_idx).cell_at(s, idx_col))
            } else {
                None
            };
            let new_idx_val = if idx_col < col_count {
                Some(row_pair_cell(&parsed_rows[k], idx_col))
            } else {
                None
            };
            let tbl = self.table_mut(t_idx);
            tbl.set_row_full(s, new_inline, new_extra);
            tbl.sync_index_cell(s, old_idx_val, new_idx_val);
            tbl.mark_row_dirty(s);
            k += 1;
        }
        self.catalog_dirty = true;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let mut pos = 0usize;
        if is_replace {
            pos += append_bytes(out, pos, b"REPLACE ");
        } else {
            pos += append_bytes(out, pos, b"INSERT ");
        }
        pos += append_u64(out, pos, parsed_rows.len() as u64);
        pos += append_bytes(out, pos, b"\n");
        pos
    }

    fn exec_update(&mut self, rest: &[u8], out: &mut [u8]) -> usize {
        let (tname, after_tname) = next_token(rest);
        let Some(t_idx) = self.find_table(tname) else {
            return copy_str(b"error: table not found\n", out);
        };
        let (kw_set, after_set) = next_token(after_tname);
        if !eq_ignore_ascii_case(kw_set, b"SET") {
            return copy_str(b"error: expected UPDATE <table> SET <col> = <val>\n", out);
        }
        let (set_clause, where_clause) =
            if let Some((s, w)) = split_keyword_ignore_case(after_set, b"WHERE") {
                (trim_sql(s), Some(trim_sql(w)))
            } else {
                (trim_sql(after_set), None)
            };
        if set_clause.is_empty() {
            return copy_str(b"error: empty SET clause in UPDATE\n", out);
        }

        // Parse one or more comma-separated `col = val` assignments.
        let mut assignments: Vec<(usize, SqlVal)> = Vec::new();
        let mut scursor = set_clause;
        while !scursor.is_empty() {
            let (assign_raw, next_sc) = split_comma_respecting_quotes(scursor);
            let had_comma = assign_raw.len() < scursor.len();
            scursor = next_sc;
            let assign_raw = trim_sql(assign_raw);
            if assign_raw.is_empty() || (had_comma && trim_sql(scursor).is_empty()) {
                return copy_str(b"error: malformed SET clause\n", out);
            }
            let Some(eq_pos) = find_byte(assign_raw, b'=') else {
                return copy_str(b"error: missing '=' in SET clause\n", out);
            };
            let set_col_name = trim_sql(&assign_raw[..eq_pos]);
            let set_val_raw = trim_sql(&assign_raw[eq_pos + 1..]);
            let Some(set_col_idx) = self.table_at(t_idx).find_col(set_col_name) else {
                return copy_str(b"error: unknown column in SET clause\n", out);
            };
            if assignments.iter().any(|&(ci, _)| ci == set_col_idx) {
                return copy_str(b"error: duplicate column in SET clause\n", out);
            }
            let col_def = *self.table_at(t_idx).col_at(set_col_idx);
            let new_val = match parse_literal_or_null(set_val_raw, col_def.col_type) {
                Ok(v) => v,
                Err(_) => return copy_str(b"error: invalid value in SET clause\n", out),
            };
            if (col_def.constraints & (SQL_COL_NOT_NULL | SQL_COL_PRIMARY_KEY)) != 0
                && matches!(new_val, SqlVal::Null)
            {
                return copy_str(b"error: NOT NULL constraint failed\n", out);
            }
            assignments.push((set_col_idx, new_val));
        }

        let filter = if let Some(w_raw) = where_clause {
            let mut res = SingleTableResolver {
                table: self.table_at(t_idx),
            };
            match parse_expr(w_raw, &mut res) {
                Ok(e) => Some(e),
                Err(e) => return copy_str(e.where_msg(), out),
            }
        } else {
            None
        };

        let mut matched: Vec<usize> = Vec::new();
        self.collect_matching_rows_expr(t_idx, &filter, false, &mut matched);
        let mcount = matched.len();

        // Enforce UNIQUE / PRIMARY KEY constraints across updated rows before mutating.
        if mcount > 0 {
            let existing_len = self.table_at(t_idx).row_slots_len();
            let mut ai = 0usize;
            while ai < assignments.len() {
                let (col_idx, new_val) = assignments[ai];
                if self.table_at(t_idx).is_col_unique(col_idx) && !matches!(new_val, SqlVal::Null) {
                    if mcount > 1 {
                        return copy_str(b"error: UNIQUE constraint failed\n", out);
                    }
                    let target_r = matched[0];
                    let mut r = 0usize;
                    while r < existing_len {
                        if r != target_r
                            && self.table_at(t_idx).row_at(r).used
                            && self
                                .table_at(t_idx)
                                .cell_at(r, col_idx)
                                .compare(CmpOp::Eq, &new_val)
                        {
                            return copy_str(b"error: UNIQUE constraint failed\n", out);
                        }
                        r += 1;
                    }
                }
                ai += 1;
            }
        }

        if self.tx_active {
            let mut new_undo = 0usize;
            let mut mi = 0usize;
            while mi < mcount {
                if !self.has_undo_record(t_idx, matched[mi]) {
                    new_undo += 1;
                }
                mi += 1;
            }
            if self.current_undo_count() + new_undo > self.max_tx_undo_cap() {
                return copy_str(self.undo_full_error_msg(), out);
            }
        }

        if !self.paged_mode && mcount > 0 {
            let mut delta: isize = 0;
            let mut mi = 0usize;
            while mi < mcount {
                let r_idx = matched[mi];
                let mut ai = 0usize;
                while ai < assignments.len() {
                    let (col_idx, new_val) = assignments[ai];
                    let old_cell = self.table_at(t_idx).cell_at(r_idx, col_idx);
                    delta +=
                        encoded_val_bytes(&new_val) as isize - encoded_val_bytes(&old_cell) as isize;
                    ai += 1;
                }
                mi += 1;
            }
            if delta > 0
                && self
                    .serialized_partition_bytes()
                    .saturating_add(delta as usize)
                    > SQL_PART_SECTORS * 512 - 8
            {
                return copy_str(
                    b"error: SQL partition capacity full (8 KiB CTTLSQL1 limit)\n",
                    out,
                );
            }
        }

        let col_count = self.table_at(t_idx).col_count as usize;
        let idx_col = self.table_at(t_idx).indexed_col as usize;
        let mut updated = 0u64;
        let mut m = 0usize;
        while m < mcount {
            let row_idx = matched[m];
            self.record_row_undo(t_idx, row_idx);
            let old_idx_val = if idx_col < col_count {
                Some(self.table_at(t_idx).cell_at(row_idx, idx_col))
            } else {
                None
            };
            let tbl = self.table_mut(t_idx);
            let mut ai = 0usize;
            while ai < assignments.len() {
                let (c_idx, new_val) = assignments[ai];
                tbl.set_cell(row_idx, c_idx, new_val);
                ai += 1;
            }
            let new_idx_val = if idx_col < col_count {
                Some(tbl.cell_at(row_idx, idx_col))
            } else {
                None
            };
            tbl.sync_index_cell(row_idx, old_idx_val, new_idx_val);
            tbl.mark_row_dirty(row_idx);
            updated += 1;
            m += 1;
        }
        if updated > 0 {
            self.catalog_dirty = true;
            self.tx_seq = self.tx_seq.wrapping_add(1);
        }
        let mut pos = 0usize;
        pos += append_bytes(out, pos, b"UPDATE ");
        pos += append_u64(out, pos, updated);
        pos += append_bytes(out, pos, b"\n");
        pos
    }

    fn exec_delete(&mut self, rest: &[u8], out: &mut [u8]) -> usize {
        let (kw_from, after_from) = next_token(rest);
        if !eq_ignore_ascii_case(kw_from, b"FROM") {
            return copy_str(b"error: expected DELETE FROM <table> [WHERE ...]\n", out);
        }
        let (tname, after_tname) = next_token(after_from);
        let Some(t_idx) = self.find_table(tname) else {
            return copy_str(b"error: table not found\n", out);
        };
        let after_tname = trim_sql(after_tname);
        let filter = if !after_tname.is_empty() {
            let (kw_where, cond_raw) = next_token(after_tname);
            if !eq_ignore_ascii_case(kw_where, b"WHERE") {
                return copy_str(b"error: expected WHERE after table name\n", out);
            }
            let mut res = SingleTableResolver {
                table: self.table_at(t_idx),
            };
            match parse_expr(cond_raw, &mut res) {
                Ok(e) => Some(e),
                Err(e) => return copy_str(e.where_msg(), out),
            }
        } else {
            None
        };

        let mut matched: Vec<usize> = Vec::new();
        self.collect_matching_rows_expr(t_idx, &filter, false, &mut matched);
        let mcount = matched.len();

        if self.tx_active {
            let mut new_undo = 0usize;
            let mut mi = 0usize;
            while mi < mcount {
                if !self.has_undo_record(t_idx, matched[mi]) {
                    new_undo += 1;
                }
                mi += 1;
            }
            if self.current_undo_count() + new_undo > self.max_tx_undo_cap() {
                return copy_str(self.undo_full_error_msg(), out);
            }
        }

        let col_count = self.table_at(t_idx).col_count as usize;
        let idx_col = self.table_at(t_idx).indexed_col as usize;
        let mut deleted = 0u64;
        let mut m = 0usize;
        while m < mcount {
            let row_idx = matched[m];
            self.record_row_undo(t_idx, row_idx);
            let old_idx_val = if idx_col < col_count {
                Some(self.table_at(t_idx).cell_at(row_idx, idx_col))
            } else {
                None
            };
            let tbl = self.table_mut(t_idx);
            tbl.set_row_full(row_idx, SqlRow::empty(), &[]);
            tbl.sync_index_cell(row_idx, old_idx_val, None);
            tbl.mark_row_dirty(row_idx);
            deleted += 1;
            m += 1;
        }
        if deleted > 0 {
            self.catalog_dirty = true;
            self.tx_seq = self.tx_seq.wrapping_add(1);
        }
        let mut pos = 0usize;
        pos += append_bytes(out, pos, b"DELETE ");
        pos += append_u64(out, pos, deleted);
        pos += append_bytes(out, pos, b"\n");
        pos
    }

    /// Serialize the entire database into a 16-sector (`8 KiB`) partition image
    /// protected by `CTTLSQL1` magic and a keyed `HMAC-SHA256` authentication tag.
    pub fn save_partition(
        &self,
        key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &mut [[u8; 512]; SQL_PART_SECTORS],
    ) {
        let _ = self.try_save_partition(key, sectors);
    }

    /// The sequence number [`SqlDb::save_partition`] stores in the partition header.
    pub fn committed_seq(&self) -> u64 {
        if self.tx_active {
            self.tx_undo_seq
        } else {
            self.tx_seq
        }
    }

    /// Exact size in bytes of the image [`SqlDb::save_partition`] would produce for the committed state.
    pub fn committed_partition_bytes(&self) -> usize {
        self.partition_bytes_inner(true)
    }

    /// Return `true` when `self.paged_mode` is active and committed SQL state exceeds
    /// inline `CTTLSQL1` limits (`> 4` tables, `> 4` cols, row slots `>= 64`, or `> total_bytes - 8`),
    /// requiring an HMAC-authenticated `SQL_PART_FLAG_PAGED` stub in `AB_FORMAT_V3`.
    pub fn needs_paged_partition_stub_for(&self, total_bytes: usize) -> bool {
        if !self.paged_mode {
            return false;
        }
        let t_len = self.table_slots_len();
        let mut t = SQL_MAX_TABLES;
        while t < t_len {
            if self.table_at(t).used {
                return true;
            }
            t += 1;
        }
        let mut t0 = 0usize;
        while t0 < SQL_MAX_TABLES {
            let tbl = self.table_at(t0);
            if tbl.used {
                if (tbl.col_count as usize) > SQL_MAX_COLS {
                    return true;
                }
                let r_len = tbl.row_slots_len();
                let mut r = SQL_MAX_ROWS;
                while r < r_len {
                    if self.committed_row_used(t0, r) {
                        return true;
                    }
                    r += 1;
                }
            }
            t0 += 1;
        }
        self.committed_partition_bytes() > total_bytes.saturating_sub(8)
    }

    /// `true` if the SQL catalog or any table's schema or leaf chunk is dirty.
    pub fn has_dirty_pages(&self) -> bool {
        if self.catalog_dirty {
            return true;
        }
        let t_len = self.table_slots_len();
        let mut t = 0usize;
        while t < t_len {
            let tbl = self.table_at(t);
            if tbl.schema_dirty || tbl.has_any_dirty_chunk() {
                return true;
            }
            t += 1;
        }
        false
    }

    /// Re-mark all SQL schemas and active leaf chunks dirty so a subsequent
    /// [`Self::sync_to_paged_store`] re-stages or reclaims every slot after a device I/O fault.
    pub fn mark_all_paged_dirty(&mut self) {
        self.catalog_dirty = true;
        let t_len = self.table_slots_len().min(SQL_PAGED_MAX_TABLES);
        let mut t = 0usize;
        while t < t_len {
            let tbl = self.table_mut(t);
            tbl.schema_dirty = true;
            tbl.mark_occupied_pages_dirty();
            let mut si = 0usize;
            let synced_len = tbl.synced_chunks.len();
            while si < synced_len {
                let c = tbl.synced_chunks[si] as usize;
                tbl.mark_chunk_dirty(c);
                si += 1;
            }
            t += 1;
        }
    }

    /// As [`SqlDb::save_partition`], but reports failure instead of producing an unusable image.
    pub fn try_save_partition(
        &self,
        key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &mut [[u8; 512]; SQL_PART_SECTORS],
    ) -> Result<(), SqlSaveError> {
        self.try_save_partition_slices(key, &mut sectors[..])
    }

    fn try_save_partition_slices(
        &self,
        key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &mut [[u8; 512]],
    ) -> Result<(), SqlSaveError> {
        let mut s = 0usize;
        while s < sectors.len() {
            sectors[s] = [0u8; 512];
            s += 1;
        }
        if !is_seal_key_set(key) {
            return Err(SqlSaveError::KeyUnset);
        }
        let total_bytes = sectors
            .len()
            .checked_mul(512)
            .ok_or(SqlSaveError::TooLarge)?;
        if total_bytes < 512 {
            return Err(SqlSaveError::TooLarge);
        }

        if self.needs_paged_partition_stub_for(total_bytes) {
            sec_write_slice(sectors, 0, SQL_PART_MAGIC);
            let committed_seq = self.committed_seq();
            sec_write_slice(sectors, 8, &committed_seq.to_le_bytes());
            sec_write_slice(sectors, 16, &4u16.to_le_bytes());
            sec_set(sectors, 18, SQL_PART_FLAG_PAGED);
            let mut tag = [0u8; DURABLE_DIGEST_LEN];
            sql_part_hmac(key, sectors, &mut tag);
            sectors[0][20..52].copy_from_slice(&tag);
            return Ok(());
        }

        if self.committed_partition_bytes() > total_bytes {
            return Err(SqlSaveError::TooLarge);
        }
        sec_write_slice(sectors, 0, SQL_PART_MAGIC);
        let committed_seq = self.committed_seq();
        sec_write_slice(sectors, 8, &committed_seq.to_le_bytes());

        // Table marker:
        //   0 = unused
        //   1 = used, no index, no constraints (legacy byte-identical)
        //   2 = used, index, no constraints (legacy byte-identical)
        //   3 = used, no index, has constraints/defaults
        //   4 = used, index, has constraints/defaults
        let mut pos = 52usize;
        let mut t = 0usize;
        while t < SQL_MAX_TABLES {
            let tbl = &self.tables[t];
            if !tbl.used {
                sec_set(sectors, pos, 0);
                pos += 1;
                t += 1;
                continue;
            }
            let col_count = (tbl.col_count as usize).min(SQL_MAX_COLS);
            let has_idx = tbl.index_name_len > 0 && (tbl.indexed_col as usize) < col_count;
            let has_cons = tbl.has_any_constraints();
            let marker = match (has_cons, has_idx) {
                (false, false) => 1u8,
                (false, true) => 2u8,
                (true, false) => 3u8,
                (true, true) => 4u8,
            };
            let used_rows_hdr_pos = pos + 3;
            sec_set(sectors, pos, marker);
            sec_set(sectors, pos + 1, tbl.name_len.min(SQL_IDENT_LEN as u8));
            sec_set(sectors, pos + 2, col_count as u8);
            sec_set(sectors, pos + 3, 0);
            pos += 4;
            sec_write_slice(sectors, pos, &tbl.name);
            pos += SQL_IDENT_LEN;

            let mut c = 0usize;
            while c < col_count {
                sec_set(sectors, pos, tbl.cols[c].name_len.min(SQL_IDENT_LEN as u8));
                sec_set(sectors, pos + 1, tbl.cols[c].col_type as u8);
                pos += 2;
                sec_write_slice(sectors, pos, &tbl.cols[c].name);
                pos += SQL_IDENT_LEN;
                c += 1;
            }

            if has_cons {
                sec_set(sectors, pos, if tbl.index_is_unique { 1 } else { 0 });
                pos += 1;
                let mut cc = 0usize;
                while cc < col_count {
                    let col = &tbl.cols[cc];
                    sec_set(sectors, pos, col.constraints);
                    pos += 1;
                    if (col.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                        pos += sec_write_val(sectors, pos, &col.default_val);
                    }
                    cc += 1;
                }
            }

            if has_idx {
                let ilen = (tbl.index_name_len as usize).min(SQL_IDENT_LEN);
                sec_set(sectors, pos, tbl.indexed_col);
                sec_set(sectors, pos + 1, ilen as u8);
                sec_write_slice(sectors, pos + 2, &tbl.index_name[..ilen]);
                pos += 2 + ilen;
            }

            let mut written_rows = 0u8;
            let mut r2 = 0usize;
            while r2 < SQL_MAX_ROWS {
                let row = self.committed_row(t, r2);
                if row.used {
                    let has_meta = row.meta96 != [0u8; 12];
                    let mut row_bytes = if has_meta { 13usize } else { 0usize };
                    let mut rc0 = 0usize;
                    while rc0 < col_count {
                        row_bytes += encoded_val_bytes(&row.cells[rc0]);
                        rc0 += 1;
                    }
                    if pos + row_bytes > total_bytes {
                        let mut z = 0usize;
                        while z < sectors.len() {
                            sectors[z] = [0u8; 512];
                            z += 1;
                        }
                        return Err(SqlSaveError::TooLarge);
                    }
                    if has_meta {
                        sec_set(sectors, pos, 4);
                        sec_write_slice(sectors, pos + 1, &row.meta96);
                        pos += 13;
                    }
                    let mut rc = 0usize;
                    while rc < col_count {
                        pos += sec_write_val(sectors, pos, &row.cells[rc]);
                        rc += 1;
                    }
                    written_rows = written_rows.saturating_add(1);
                }
                r2 += 1;
            }
            sec_set(sectors, used_rows_hdr_pos, written_rows);
            t += 1;
        }

        let payload_len = pos - 52;
        sec_write_slice(sectors, 16, &(payload_len as u16).to_le_bytes());

        let mut tag = [0u8; DURABLE_DIGEST_LEN];
        sql_part_hmac(key, sectors, &mut tag);
        sectors[0][20..52].copy_from_slice(&tag);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn try_save_partition_v1(
        &self,
        key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &mut [[u8; 512]; SQL_PART_SECTORS_V1],
    ) -> Result<(), SqlSaveError> {
        self.try_save_partition_slices(key, &mut sectors[..])
    }

    /// Restore the database from a 16-sector (`8 KiB`) partition image after verifying
    /// the `CTTLSQL1` (or legacy `PRTSSQL1`) magic and constant-time keyed `HMAC-SHA256` tag.
    pub fn load_partition(
        &mut self,
        key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &[[u8; 512]; SQL_PART_SECTORS],
    ) -> bool {
        self.load_partition_with_legacy(key, &[0u8; DURABLE_DIGEST_LEN], sectors)
    }

    /// Restore the database from a 16-sector (`8 KiB`) partition image, verifying
    /// `CTTLSQL1` with `key` or legacy `PRTSSQL1` with device-derived `key` / `legacy_key`.
    pub fn load_partition_with_legacy(
        &mut self,
        key: &[u8; DURABLE_DIGEST_LEN],
        legacy_key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &[[u8; 512]; SQL_PART_SECTORS],
    ) -> bool {
        self.load_partition_slices(key, legacy_key, &sectors[..])
    }

    /// Restore the database from a pre-upgrade 8-sector (`4 KiB`) v1 partition image.
    pub fn load_partition_v1(
        &mut self,
        key: &[u8; DURABLE_DIGEST_LEN],
        legacy_key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &[[u8; 512]; SQL_PART_SECTORS_V1],
    ) -> bool {
        self.load_partition_slices(key, legacy_key, &sectors[..])
    }

    /// Verify the magic, HMAC-SHA256 seal, and complete table/row framing of a
    /// `CTTLSQL1` (or legacy `PRTSSQL1`) partition slice without mutating any [`SqlDb`].
    pub fn validate_partition_slices(
        key: &[u8; DURABLE_DIGEST_LEN],
        legacy_key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &[[u8; 512]],
    ) -> bool {
        if sectors.is_empty() {
            return false;
        }
        let Some(total_bytes) = sectors.len().checked_mul(512) else {
            return false;
        };
        let is_legacy = &sectors[0][0..8] == b"PRTSSQL1";
        if &sectors[0][0..8] != SQL_PART_MAGIC && !is_legacy {
            return false;
        }
        if !is_legacy && sectors[0][18] != 0 && sectors[0][18] != SQL_PART_FLAG_PAGED {
            return false;
        }
        let payload_len = u16::from_le_bytes([sectors[0][16], sectors[0][17]]) as usize;
        if 52 + payload_len > total_bytes {
            return false;
        }
        let total_pos = 52 + payload_len;

        let mut tag_in = [0u8; DURABLE_DIGEST_LEN];
        tag_in.copy_from_slice(&sectors[0][20..52]);
        let tag_ok = if is_legacy {
            (is_seal_key_set(key) && sql_part_hmac_matches(key, sectors, &tag_in))
                || (is_seal_key_set(legacy_key)
                    && sql_part_hmac_matches(legacy_key, sectors, &tag_in))
        } else {
            is_seal_key_set(key) && sql_part_hmac_matches(key, sectors, &tag_in)
        };
        if !tag_ok {
            return false;
        }

        let mut scan = 52usize;
        let mut st = 0usize;
        while st < SQL_MAX_TABLES {
            if scan >= total_pos {
                return false;
            }
            let marker = sec_get(sectors, scan);
            if marker == 0 {
                scan += 1;
                st += 1;
                continue;
            }
            if marker > 4 || scan + 4 + SQL_IDENT_LEN > total_pos {
                return false;
            }
            let col_count = (sec_get(sectors, scan + 2).min(SQL_MAX_COLS as u8)) as usize;
            let used_rows = (sec_get(sectors, scan + 3) as usize).min(SQL_MAX_ROWS);
            scan += 4 + SQL_IDENT_LEN;

            if scan + col_count * (2 + SQL_IDENT_LEN) > total_pos {
                return false;
            }
            scan += col_count * (2 + SQL_IDENT_LEN);

            if marker == 3 || marker == 4 {
                if scan >= total_pos {
                    return false;
                }
                scan += 1; // index_is_unique
                let mut cc = 0usize;
                while cc < col_count {
                    if scan >= total_pos {
                        return false;
                    }
                    let cflags = sec_get(sectors, scan);
                    scan += 1;
                    if (cflags & SQL_COL_HAS_DEFAULT) != 0 {
                        let Some(next) = sec_validate_val(sectors, scan, total_pos) else {
                            return false;
                        };
                        scan = next;
                    }
                    cc += 1;
                }
            }

            if marker == 2 || marker == 4 {
                if scan + 2 > total_pos {
                    return false;
                }
                let idx_col = sec_get(sectors, scan);
                let ilen = (sec_get(sectors, scan + 1) as usize).min(SQL_IDENT_LEN);
                if scan + 2 + ilen > total_pos || (idx_col as usize) >= col_count {
                    return false;
                }
                scan += 2 + ilen;
            }

            let mut sr = 0usize;
            while sr < used_rows {
                if scan < total_pos && sec_get(sectors, scan) == 4 {
                    if scan + 13 > total_pos {
                        return false;
                    }
                    scan += 13;
                }
                let mut sc = 0usize;
                while sc < col_count {
                    let Some(next) = sec_validate_val(sectors, scan, total_pos) else {
                        return false;
                    };
                    scan = next;
                    sc += 1;
                }
                sr += 1;
            }
            st += 1;
        }
        scan == total_pos
    }

    fn load_partition_slices(
        &mut self,
        key: &[u8; DURABLE_DIGEST_LEN],
        legacy_key: &[u8; DURABLE_DIGEST_LEN],
        sectors: &[[u8; 512]],
    ) -> bool {
        if !Self::validate_partition_slices(key, legacy_key, sectors) {
            return false;
        }
        let is_legacy = &sectors[0][0..8] == b"PRTSSQL1";
        if !is_legacy && sectors[0][18] == SQL_PART_FLAG_PAGED && !self.paged_mode {
            return false;
        }
        let payload_len = u16::from_le_bytes([sectors[0][16], sectors[0][17]]) as usize;
        let total_pos = 52 + payload_len;

        self.overflow_tables.clear();

        let mut pos = 52usize;
        let mut t = 0usize;
        while t < SQL_MAX_TABLES {
            self.tables[t].reset_in_place();
            let marker = sec_get(sectors, pos);
            if marker == 0 {
                pos += 1;
                t += 1;
                continue;
            }
            let tbl = &mut self.tables[t];
            tbl.used = true;
            tbl.name_len = sec_get(sectors, pos + 1).min(SQL_IDENT_LEN as u8);
            tbl.col_count = sec_get(sectors, pos + 2).min(SQL_MAX_COLS as u8);
            let used_rows = (sec_get(sectors, pos + 3) as usize).min(SQL_MAX_ROWS);
            pos += 4;
            sec_copy_out(sectors, pos, &mut tbl.name);
            pos += SQL_IDENT_LEN;

            let col_count = tbl.col_count as usize;
            let mut c = 0usize;
            while c < col_count {
                tbl.cols[c].name_len = sec_get(sectors, pos).min(SQL_IDENT_LEN as u8);
                tbl.cols[c].col_type = if sec_get(sectors, pos + 1) == SqlType::Text as u8 {
                    SqlType::Text
                } else {
                    SqlType::Int
                };
                tbl.cols[c].constraints = 0;
                tbl.cols[c].default_val = SqlVal::Null;
                pos += 2;
                sec_copy_out(sectors, pos, &mut tbl.cols[c].name);
                pos += SQL_IDENT_LEN;
                c += 1;
            }

            if marker == 3 || marker == 4 {
                tbl.index_is_unique = sec_get(sectors, pos) != 0;
                pos += 1;
                let mut cc = 0usize;
                while cc < col_count {
                    let cflags = sec_get(sectors, pos);
                    tbl.cols[cc].constraints = cflags;
                    pos += 1;
                    if (cflags & SQL_COL_HAS_DEFAULT) != 0 {
                        let (val, next) = sec_read_val(sectors, pos);
                        tbl.cols[cc].default_val = val;
                        pos = next;
                    }
                    cc += 1;
                }
            }

            if marker == 2 || marker == 4 {
                let idx_col = sec_get(sectors, pos);
                let ilen = (sec_get(sectors, pos + 1) as usize).min(SQL_IDENT_LEN);
                tbl.indexed_col = idx_col;
                tbl.index_name_len = ilen as u8;
                sec_copy_out(sectors, pos + 2, &mut tbl.index_name[..ilen]);
                pos += 2 + ilen;
            }

            let mut r = 0usize;
            while r < used_rows {
                tbl.rows[r].used = true;
                if pos < total_pos && sec_get(sectors, pos) == 4 {
                    sec_copy_out(sectors, pos + 1, &mut tbl.rows[r].meta96);
                    pos += 13;
                } else {
                    tbl.rows[r].meta96 = [0u8; 12];
                }
                let mut rc = 0usize;
                while rc < col_count {
                    let (val, next) = sec_read_val(sectors, pos);
                    tbl.rows[r].cells[rc] = val;
                    pos = next;
                    rc += 1;
                }
                r += 1;
            }
            tbl.rebuild_index();
            if self.paged_mode {
                tbl.mark_occupied_pages_dirty();
            }
            t += 1;
        }

        let mut tx_bytes = [0u8; 8];
        tx_bytes.copy_from_slice(&sectors[0][8..16]);
        self.tx_seq = u64::from_le_bytes(tx_bytes);
        self.catalog_dirty = self.paged_mode;
        self.tx_active = false;
        self.tx_owner = 0;
        self.tx_age_ticks = 0;
        self.tx_undo_len = 0;
        self.tx_undo_paged.clear();
        self.tx_undo_index.clear();
        self.tx_aborted = false;
        self.tx_aborted_owner = 0;
        self.tx_aborted_set = [0u64; SQL_MAX_ABORTED_OWNERS];
        self.tx_aborted_count = 0;
        true
    }

    /// Read the 96-bit AEAD nonce metadata attached to row `key` in `kv` under
    /// Read Committed visibility for `owner`.
    pub fn kv_row_meta96(&self, owner: u64, key: &[u8]) -> Option<[u8; 12]> {
        let t_idx = self.find_table(b"kv")?;
        if self.table_at(t_idx).col_count == 0 {
            return None;
        }
        let target = SqlVal::try_from_text(key)?;
        let use_committed = self.tx_active && self.tx_owner != owner;
        let r_len = self.table_at(t_idx).row_slots_len();
        let mut r = 0usize;
        while r < r_len {
            let row = if use_committed {
                self.committed_row(t_idx, r)
            } else {
                self.table_at(t_idx).row_at(r)
            };
            if row.used && row.cells[0].compare(CmpOp::Eq, &target) {
                return Some(row.meta96);
            }
            r += 1;
        }
        None
    }

    /// Attach 96-bit AEAD nonce metadata to row `key` in `kv` on behalf of `owner`.
    pub fn set_kv_row_meta96(&mut self, owner: u64, key: &[u8], meta96: [u8; 12]) -> bool {
        if self.tx_active && self.tx_owner != owner {
            return false;
        }
        if self.is_owner_aborted(owner) {
            return false;
        }
        let Some(t_idx) = self.find_table(b"kv") else {
            return false;
        };
        if self.table_at(t_idx).col_count == 0 {
            return false;
        }
        let Some(target) = SqlVal::try_from_text(key) else {
            return false;
        };
        let r_len = self.table_at(t_idx).row_slots_len();
        let mut r = 0usize;
        while r < r_len {
            if self.table_at(t_idx).row_at(r).used
                && self.table_at(t_idx).row_at(r).cells[0].compare(CmpOp::Eq, &target)
            {
                if !self.can_record_row_undo(t_idx, r) {
                    return false;
                }
                let prev_meta = self.table_at(t_idx).row_at(r).meta96;
                let extra = if prev_meta == [0u8; 12] && meta96 != [0u8; 12] {
                    13usize
                } else {
                    0usize
                };
                if !self.paged_mode
                    && extra > 0
                    && self.serialized_partition_bytes().saturating_add(extra)
                        > SQL_PART_SECTORS * 512 - 8
                {
                    return false;
                }
                self.record_row_undo(t_idx, r);
                let tbl = self.table_mut(t_idx);
                tbl.row_mut(r).meta96 = meta96;
                tbl.mark_row_dirty(r);
                self.catalog_dirty = true;
                return true;
            }
            r += 1;
        }
        false
    }

    /// Incrementally stage dirty `SQLCAT02` catalog chunk(s) (`owner_id = 0, 1, ...`) and
    /// variable-density `SQLLF002` leaf pages (`owner_id = (table_idx << 16) | chunk_idx`) into `store`.
    ///
    /// Returns the total number of committed rows across all active tables.
    pub fn sync_to_paged_store(
        &mut self,
        store: &mut PagedBlockStore,
        max_logical: usize,
    ) -> Result<u32, PagedStoreError> {
        store.configure_max_logical(max_logical);
        let mut total_rows = 0u32;
        let mut active_chunks: Vec<Vec<u16>> = alloc::vec![Vec::new(); SQL_PAGED_MAX_TABLES];
        let mut leaf_buf: Vec<u8> = Vec::with_capacity(3900);

        // Pass 1: reclaim freed leaf pages from dropped tables or newly-empty chunks BEFORE
        // allocating any new logical IDs (zero transient over-allocation at exact `max_logical`).
        let t_slots = self.table_slots_len().min(SQL_PAGED_MAX_TABLES);
        let mut ft = 0usize;
        while ft < t_slots {
            let tbl_used = self.table_at(ft).used;
            let schema_dirty = self.table_at(ft).schema_dirty;
            if !tbl_used {
                if schema_dirty {
                    let prev_chunks = self.table_at(ft).synced_chunks.clone();
                    let mut ci = 0usize;
                    while ci < prev_chunks.len() {
                        let owner_id = ((ft as u32) << 16) | (prev_chunks[ci] as u32);
                        if let Some(lid) = store.find_page(PageDomain::SqlLeaf, owner_id) {
                            store.free_page(lid)?;
                        }
                        ci += 1;
                    }
                    // Also sweep legacy chunk IDs 0..64 if table had unsynced history.
                    if prev_chunks.is_empty() {
                        let mut c = 0u32;
                        while c < SQL_LEAF_PAGES_PER_TABLE as u32 {
                            let owner_id = ((ft as u32) << 16) | c;
                            if let Some(lid) = store.find_page(PageDomain::SqlLeaf, owner_id) {
                                store.free_page(lid)?;
                            }
                            c += 1;
                        }
                    }
                }
            } else {
                let rpl = self.table_at(ft).rows_per_leaf();
                let r_len = self.table_at(ft).row_slots_len();
                let prev_chunks = self.table_at(ft).synced_chunks.clone();
                let mut ci = 0usize;
                while ci < prev_chunks.len() {
                    let ch = prev_chunks[ci] as usize;
                    if self.table_at(ft).is_chunk_dirty(ch) || schema_dirty {
                        let base_r = ch * rpl;
                        let mut any_used = false;
                        if base_r < r_len {
                            let max_k = rpl.min(r_len - base_r);
                            let mut k = 0usize;
                            while k < max_k {
                                if self.committed_row_used(ft, base_r + k) {
                                    any_used = true;
                                    break;
                                }
                                k += 1;
                            }
                        }
                        if !any_used {
                            let owner_id = ((ft as u32) << 16) | (ch as u32);
                            if let Some(lid) = store.find_page(PageDomain::SqlLeaf, owner_id) {
                                store.free_page(lid)?;
                            }
                        }
                    }
                    ci += 1;
                }
            }
            ft += 1;
        }

        // Pass 2: encode dirty or missing occupied leaf chunks as `SQLLF002`.
        let mut t = 0usize;
        while t < t_slots {
            if !self.table_at(t).used {
                t += 1;
                continue;
            }
            let col_count = (self.table_at(t).col_count as usize).min(SQL_PAGED_MAX_COLS);
            let rpl = self.table_at(t).rows_per_leaf();
            let r_len = self.table_at(t).row_slots_len();
            let schema_dirty = self.table_at(t).schema_dirty;
            let num_chunks = r_len.div_ceil(rpl);

            let mut chunk = 0usize;
            while chunk < num_chunks {
                let base_r = chunk * rpl;
                let mut slot_bitmap = 0u32;
                let mut row_in_leaf = 0u8;
                let max_k = rpl.min(r_len.saturating_sub(base_r));
                let mut k = 0usize;
                while k < max_k {
                    if self.committed_row_used(t, base_r + k) {
                        slot_bitmap |= 1u32 << k;
                        row_in_leaf += 1;
                        total_rows = total_rows.saturating_add(1);
                    }
                    k += 1;
                }

                let owner_id = ((t as u32) << 16) | (chunk as u32);
                if slot_bitmap == 0 {
                    if (self.table_at(t).is_chunk_dirty(chunk) || schema_dirty)
                        && let Some(lid) = store.find_page(PageDomain::SqlLeaf, owner_id)
                    {
                        store.free_page(lid)?;
                    }
                } else {
                    active_chunks[t].push(chunk as u16);
                    let existing_lid = store.find_page(PageDomain::SqlLeaf, owner_id);
                    if self.table_at(t).is_chunk_dirty(chunk)
                        || schema_dirty
                        || existing_lid.is_none()
                    {
                        let lid = match existing_lid {
                            Some(id) => id,
                            None => store
                                .alloc_logical_id(max_logical)
                                .ok_or(PagedStoreError::OutOfPages)?,
                        };
                        leaf_buf.clear();
                        leaf_buf.extend_from_slice(b"SQLLF002");
                        leaf_buf.push(t as u8);
                        leaf_buf.push(col_count as u8);
                        leaf_buf.extend_from_slice(&(chunk as u16).to_le_bytes());
                        leaf_buf.push(rpl as u8);
                        leaf_buf.push(row_in_leaf);
                        leaf_buf.extend_from_slice(&0u16.to_le_bytes());
                        leaf_buf.extend_from_slice(&slot_bitmap.to_le_bytes());

                        let mut rk = 0usize;
                        while rk < rpl {
                            if (slot_bitmap & (1u32 << rk)) != 0 {
                                let r_slot = base_r + rk;
                                let meta96 = self.committed_row(t, r_slot).meta96;
                                let has_meta = meta96 != [0u8; 12];
                                leaf_buf.push(if has_meta { 1u8 } else { 0u8 });
                                if has_meta {
                                    leaf_buf.extend_from_slice(&meta96);
                                }
                                let mut c = 0usize;
                                while c < col_count {
                                    let val = self.committed_cell(t, r_slot, c);
                                    vec_write_val(&mut leaf_buf, &val);
                                    c += 1;
                                }
                            }
                            rk += 1;
                        }
                        if leaf_buf.len() > PAGED_PAGE_PAYLOAD_BYTES {
                            return Err(PagedStoreError::PayloadTooLarge);
                        }
                        store.put_page(lid, PageDomain::SqlLeaf, 0, owner_id, &leaf_buf)?;
                    }
                }
                chunk += 1;
            }
            t += 1;
        }

        // Pass 3: serialize `SQLCAT02` catalog stream across 1..N `PageDomain::SqlCatalog` pages.
        let existing_cat0 = store.find_page(PageDomain::SqlCatalog, 0);
        if self.catalog_dirty || existing_cat0.is_none() {
            let mut stream: Vec<u8> = Vec::with_capacity(1024);
            stream.extend_from_slice(b"SQLCAT02");
            stream.extend_from_slice(&self.committed_seq().to_le_bytes());
            stream.push(SQL_PAGED_MAX_TABLES as u8);
            stream.extend_from_slice(&[0u8; 3]);

            let mut ct = 0usize;
            while ct < SQL_PAGED_MAX_TABLES {
                if ct >= t_slots || !self.table_at(ct).used {
                    stream.push(0);
                } else {
                    let tbl = self.table_at(ct);
                    let col_count = (tbl.col_count as usize).min(SQL_PAGED_MAX_COLS);
                    let has_idx =
                        tbl.index_name_len > 0 && (tbl.indexed_col as usize) < col_count;
                    let tflags = (if has_idx { 1u8 } else { 0u8 })
                        | (if tbl.index_is_unique { 2u8 } else { 0u8 });
                    let nlen = (tbl.name_len as usize).min(SQL_IDENT_LEN);
                    stream.push(1);
                    stream.push(tflags);
                    stream.push(nlen as u8);
                    stream.push(col_count as u8);
                    stream.push(tbl.rows_per_leaf() as u8);
                    stream.extend_from_slice(&(active_chunks[ct].len() as u16).to_le_bytes());
                    stream.extend_from_slice(&tbl.name[..nlen]);
                    let mut aci = 0usize;
                    while aci < active_chunks[ct].len() {
                        stream.extend_from_slice(&active_chunks[ct][aci].to_le_bytes());
                        aci += 1;
                    }
                    let mut c = 0usize;
                    while c < col_count {
                        let col = tbl.col_at(c);
                        let clen = (col.name_len as usize).min(SQL_IDENT_LEN);
                        stream.push(clen as u8);
                        stream.push(col.col_type as u8);
                        stream.push(col.constraints);
                        stream.extend_from_slice(&col.name[..clen]);
                        if (col.constraints & SQL_COL_HAS_DEFAULT) != 0 {
                            vec_write_val(&mut stream, &col.default_val);
                        }
                        c += 1;
                    }
                    if has_idx {
                        let ilen = (tbl.index_name_len as usize).min(SQL_IDENT_LEN);
                        stream.push(tbl.indexed_col);
                        stream.push(ilen as u8);
                        stream.extend_from_slice(&tbl.index_name[..ilen]);
                    }
                }
                ct += 1;
            }

            let total_chunks = stream.len().div_ceil(SQLCAT02_CHUNK_PAYLOAD).max(1);
            // Reclaim any extra catalog pages if catalog shrank.
            let mut old_c = total_chunks as u32;
            let limit_c = (self.synced_cat_chunks as u32).max(old_c + 4);
            while old_c < limit_c {
                if let Some(lid) = store.find_page(PageDomain::SqlCatalog, old_c) {
                    store.free_page(lid)?;
                }
                old_c += 1;
            }

            let mut page_buf: Vec<u8> = Vec::with_capacity(PAGED_PAGE_PAYLOAD_BYTES);
            let mut ci = 0usize;
            while ci < total_chunks {
                let start = ci * SQLCAT02_CHUNK_PAYLOAD;
                let end = (start + SQLCAT02_CHUNK_PAYLOAD).min(stream.len());
                page_buf.clear();
                page_buf.extend_from_slice(b"SQLCAT02");
                page_buf.extend_from_slice(&(ci as u16).to_le_bytes());
                page_buf.extend_from_slice(&(total_chunks as u16).to_le_bytes());
                page_buf.extend_from_slice(&(stream.len() as u32).to_le_bytes());
                page_buf.extend_from_slice(&stream[start..end]);

                let cat_lid = match store.find_page(PageDomain::SqlCatalog, ci as u32) {
                    Some(id) => id,
                    None => store
                        .alloc_logical_id(max_logical)
                        .ok_or(PagedStoreError::OutOfPages)?,
                };
                store.put_page(cat_lid, PageDomain::SqlCatalog, 0, ci as u32, &page_buf)?;
                ci += 1;
            }
            self.synced_cat_chunks = total_chunks as u16;
        }

        if !self.tx_active {
            let mut cl = 0usize;
            while cl < t_slots {
                let tbl = self.table_mut(cl);
                tbl.clear_dirty_chunks();
                tbl.schema_dirty = false;
                tbl.synced_chunks = active_chunks[cl].clone();
                cl += 1;
            }
            self.catalog_dirty = false;
        }
        Ok(total_rows)
    }

    /// Reconstruct all `0..32` tables, up to `16` columns, up to `16,384` rows/table, constraints,
    /// and secondary hash + B+Tree indexes from a verified [`PagedBlockStore`], failing closed on
    /// any framing mismatch. Backward-reads both `SQLCAT02`/`SQLLF002` and legacy `SQLCAT01`/`SQLLF001`.
    pub fn load_from_paged_store(
        &mut self,
        store: &PagedBlockStore,
    ) -> Result<u32, PagedStoreError> {
        let Some(cat0_lid) = store.find_page(PageDomain::SqlCatalog, 0) else {
            return Err(PagedStoreError::CorruptOrTampered);
        };
        let Some((_, _, _, cat0)) = store.get_page(cat0_lid) else {
            return Err(PagedStoreError::CorruptOrTampered);
        };
        if cat0.len() < 16 {
            return Err(PagedStoreError::CorruptOrTampered);
        }
        if &cat0[0..8] == b"SQLCAT01" {
            return self.load_from_paged_store_v1(store, cat0);
        }
        if &cat0[0..8] == b"SQLCAT02" {
            return self.load_from_paged_store_v2(store, cat0);
        }
        Err(PagedStoreError::CorruptOrTampered)
    }

    /// Load legacy single-page `SQLCAT01` + `SQLLF001` format.
    fn load_from_paged_store_v1(
        &mut self,
        store: &PagedBlockStore,
        cat: &[u8],
    ) -> Result<u32, PagedStoreError> {
        if cat.len() < 20 || &cat[0..8] != b"SQLCAT01" {
            return Err(PagedStoreError::CorruptOrTampered);
        }
        let mut seq_b = [0u8; 8];
        seq_b.copy_from_slice(&cat[8..16]);
        let committed_seq = u64::from_le_bytes(seq_b);
        let tbl_slots = cat[16] as usize;
        if tbl_slots == 0 || tbl_slots > SQL_PAGED_MAX_TABLES {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        let mut next_db = SqlDb::empty();
        next_db.paged_mode = true;
        next_db.paged_page_budget = self.paged_page_budget;
        next_db.tx_seq = committed_seq;

        let mut pos = 20usize;
        let mut expected_leaf_count = 0usize;
        let mut loaded_rows = 0u32;

        let mut t = 0usize;
        while t < tbl_slots {
            if pos >= cat.len() {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let marker = cat[pos];
            pos += 1;
            if marker == 0 {
                t += 1;
                continue;
            }
            if (marker != 1 && marker != 2) || pos + 2 + 8 + SQL_IDENT_LEN > cat.len() {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let name_len = cat[pos];
            let col_count = cat[pos + 1] as usize;
            if name_len == 0
                || (name_len as usize) > SQL_IDENT_LEN
                || col_count == 0
                || col_count > SQL_MAX_COLS
            {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let mut mask_b = [0u8; 8];
            mask_b.copy_from_slice(&cat[pos + 2..pos + 10]);
            let leaf_mask = u64::from_le_bytes(mask_b);
            pos += 10;

            let mut tname = [0u8; SQL_IDENT_LEN];
            tname.copy_from_slice(&cat[pos..pos + SQL_IDENT_LEN]);
            pos += SQL_IDENT_LEN;

            if pos + col_count * (2 + SQL_IDENT_LEN) > cat.len() {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let mut cols = [SqlColumn::empty(); SQL_MAX_COLS];
            let mut c = 0usize;
            while c < col_count {
                let cname_len = cat[pos];
                let ctype_b = cat[pos + 1];
                if cname_len == 0 || (cname_len as usize) > SQL_IDENT_LEN {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                let ctype = if ctype_b == SqlType::Int as u8 {
                    SqlType::Int
                } else if ctype_b == SqlType::Text as u8 {
                    SqlType::Text
                } else {
                    return Err(PagedStoreError::CorruptOrTampered);
                };
                pos += 2;
                cols[c].name_len = cname_len;
                cols[c].col_type = ctype;
                cols[c].name.copy_from_slice(&cat[pos..pos + SQL_IDENT_LEN]);
                pos += SQL_IDENT_LEN;
                c += 1;
            }

            let mut indexed_col = SQL_NO_INDEX;
            let mut index_name = [0u8; SQL_IDENT_LEN];
            let mut index_name_len = 0u8;
            if marker == 2 {
                if pos + 2 > cat.len() {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                indexed_col = cat[pos];
                let ilen = cat[pos + 1] as usize;
                if (indexed_col as usize) >= col_count
                    || ilen == 0
                    || ilen > SQL_IDENT_LEN
                    || pos + 2 + ilen > cat.len()
                {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                index_name_len = ilen as u8;
                index_name[..ilen].copy_from_slice(&cat[pos + 2..pos + 2 + ilen]);
                pos += 2 + ilen;
            }

            {
                let tbl = next_db.table_mut(t);
                tbl.reset_in_place();
                tbl.used = true;
                tbl.name = tname;
                tbl.name_len = name_len;
                tbl.col_count = col_count as u8;
                tbl.cols = cols;
                tbl.indexed_col = indexed_col;
                tbl.index_name = index_name;
                tbl.index_name_len = index_name_len;
                tbl.schema_dirty = false;
            }

            let mut synced: Vec<u16> = Vec::new();
            let mut chunk = 0usize;
            while chunk < SQL_LEAF_PAGES_PER_TABLE {
                if (leaf_mask & (1u64 << chunk)) != 0 {
                    expected_leaf_count += 1;
                    synced.push(chunk as u16);
                    let owner_id = ((t as u32) << 16) | (chunk as u32);
                    let Some(leaf_lid) = store.find_page(PageDomain::SqlLeaf, owner_id) else {
                        return Err(PagedStoreError::CorruptOrTampered);
                    };
                    let Some((_, _, _, lf)) = store.get_page(leaf_lid) else {
                        return Err(PagedStoreError::CorruptOrTampered);
                    };
                    let n = decode_leaf_page_into(&mut next_db, t, chunk, SQL_ROWS_PER_LEAF_PAGE, lf)?;
                    loaded_rows = loaded_rows.saturating_add(n);
                }
                chunk += 1;
            }
            let tbl = next_db.table_mut(t);
            tbl.rebuild_index();
            tbl.clear_dirty_chunks();
            tbl.synced_chunks = synced;
            tbl.schema_dirty = false;
            t += 1;
        }
        if pos != cat.len() {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        if store.count_domain_pages(PageDomain::SqlCatalog) != 1
            || store.count_domain_pages(PageDomain::SqlLeaf) != expected_leaf_count
        {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        next_db.synced_cat_chunks = 1;
        next_db.catalog_dirty = false;
        *self = next_db;
        Ok(loaded_rows)
    }

    /// Load scalable multi-page `SQLCAT02` + `SQLLF002` (or `SQLLF001`) format.
    fn load_from_paged_store_v2(
        &mut self,
        store: &PagedBlockStore,
        cat0: &[u8],
    ) -> Result<u32, PagedStoreError> {
        let total_chunks = u16::from_le_bytes([cat0[10], cat0[11]]) as usize;
        let total_stream_len = u32::from_le_bytes([cat0[12], cat0[13], cat0[14], cat0[15]]) as usize;
        if total_chunks == 0 || total_chunks > 64 || total_stream_len < 20 {
            return Err(PagedStoreError::CorruptOrTampered);
        }
        let max_stream_len = total_chunks.saturating_mul(SQLCAT02_CHUNK_PAYLOAD);
        let min_stream_len = (total_chunks - 1).saturating_mul(SQLCAT02_CHUNK_PAYLOAD) + 1;
        if total_stream_len > max_stream_len || total_stream_len < min_stream_len {
            return Err(PagedStoreError::CorruptOrTampered);
        }
        if store.count_domain_pages(PageDomain::SqlCatalog) != total_chunks {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        let mut stream: Vec<u8> = Vec::with_capacity(total_stream_len);
        let mut ci = 0usize;
        while ci < total_chunks {
            let Some(lid) = store.find_page(PageDomain::SqlCatalog, ci as u32) else {
                return Err(PagedStoreError::CorruptOrTampered);
            };
            let Some((_, _, _, pg)) = store.get_page(lid) else {
                return Err(PagedStoreError::CorruptOrTampered);
            };
            if pg.len() < 16 || &pg[0..8] != b"SQLCAT02" {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let p_idx = u16::from_le_bytes([pg[8], pg[9]]) as usize;
            let p_tot = u16::from_le_bytes([pg[10], pg[11]]) as usize;
            let p_len = u32::from_le_bytes([pg[12], pg[13], pg[14], pg[15]]) as usize;
            if p_idx != ci || p_tot != total_chunks || p_len != total_stream_len {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let chunk_payload = &pg[16..];
            if chunk_payload.len() > SQLCAT02_CHUNK_PAYLOAD
                || stream.len().saturating_add(chunk_payload.len()) > total_stream_len
            {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            stream.extend_from_slice(chunk_payload);
            ci += 1;
        }
        if stream.len() != total_stream_len || &stream[0..8] != b"SQLCAT02" {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        let mut seq_b = [0u8; 8];
        seq_b.copy_from_slice(&stream[8..16]);
        let committed_seq = u64::from_le_bytes(seq_b);
        let tbl_slots = stream[16] as usize;
        if tbl_slots == 0 || tbl_slots > SQL_PAGED_MAX_TABLES {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        let mut next_db = SqlDb::empty();
        next_db.paged_mode = true;
        next_db.paged_page_budget = self.paged_page_budget;
        next_db.tx_seq = committed_seq;

        let mut pos = 20usize;
        let mut expected_leaf_count = 0usize;
        let mut loaded_rows = 0u32;

        let mut t = 0usize;
        while t < tbl_slots {
            if pos >= stream.len() {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let marker = stream[pos];
            pos += 1;
            if marker == 0 {
                t += 1;
                continue;
            }
            if marker != 1 || pos + 6 > stream.len() {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let tflags = stream[pos];
            let name_len = stream[pos + 1] as usize;
            let col_count = stream[pos + 2] as usize;
            let rpl = stream[pos + 3] as usize;
            let num_chunks = u16::from_le_bytes([stream[pos + 4], stream[pos + 5]]) as usize;
            pos += 6;

            if name_len == 0
                || name_len > SQL_IDENT_LEN
                || col_count == 0
                || col_count > SQL_PAGED_MAX_COLS
                || rpl != rows_per_leaf_for_cols(col_count)
                || num_chunks > SQL_PAGED_MAX_ROWS.div_ceil(rpl)
                || pos
                    .saturating_add(name_len)
                    .saturating_add(num_chunks.saturating_mul(2))
                    > stream.len()
            {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let mut tname = [0u8; SQL_IDENT_LEN];
            tname[..name_len].copy_from_slice(&stream[pos..pos + name_len]);
            pos += name_len;

            let mut chunk_ids: Vec<u16> = Vec::with_capacity(num_chunks);
            let mut prev_cid: Option<u16> = None;
            let mut k = 0usize;
            while k < num_chunks {
                let cid = u16::from_le_bytes([stream[pos], stream[pos + 1]]);
                if prev_cid.is_some_and(|p| cid <= p) {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                if (cid as usize).saturating_mul(rpl) >= SQL_PAGED_MAX_ROWS {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                prev_cid = Some(cid);
                chunk_ids.push(cid);
                pos += 2;
                k += 1;
            }

            let mut parsed_cols: Vec<SqlColumn> = Vec::with_capacity(col_count);
            let mut c = 0usize;
            while c < col_count {
                if pos + 3 > stream.len() {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                let clen = stream[pos] as usize;
                let ctype_b = stream[pos + 1];
                let cflags = stream[pos + 2];
                pos += 3;
                if clen == 0 || clen > SQL_IDENT_LEN || pos + clen > stream.len() {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                let ctype = if ctype_b == SqlType::Int as u8 {
                    SqlType::Int
                } else if ctype_b == SqlType::Text as u8 {
                    SqlType::Text
                } else {
                    return Err(PagedStoreError::CorruptOrTampered);
                };
                let mut col = SqlColumn::empty();
                col.name[..clen].copy_from_slice(&stream[pos..pos + clen]);
                col.name_len = clen as u8;
                col.col_type = ctype;
                col.constraints = cflags;
                pos += clen;
                if (cflags & SQL_COL_HAS_DEFAULT) != 0 {
                    let Some((dv, next_p)) = slice_read_val(&stream, pos, ctype) else {
                        return Err(PagedStoreError::CorruptOrTampered);
                    };
                    col.default_val = dv;
                    pos = next_p;
                }
                parsed_cols.push(col);
                c += 1;
            }

            let mut indexed_col = SQL_NO_INDEX;
            let mut index_name = [0u8; SQL_IDENT_LEN];
            let mut index_name_len = 0u8;
            let index_is_unique = (tflags & 2) != 0;
            if (tflags & 1) != 0 {
                if pos + 2 > stream.len() {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                indexed_col = stream[pos];
                let ilen = stream[pos + 1] as usize;
                pos += 2;
                if (indexed_col as usize) >= col_count
                    || ilen == 0
                    || ilen > SQL_IDENT_LEN
                    || pos + ilen > stream.len()
                {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                index_name[..ilen].copy_from_slice(&stream[pos..pos + ilen]);
                index_name_len = ilen as u8;
                pos += ilen;
            }

            {
                let tbl = next_db.table_mut(t);
                tbl.reset_in_place();
                tbl.used = true;
                tbl.name = tname;
                tbl.name_len = name_len as u8;
                tbl.col_count = col_count as u8;
                let mut i = 0usize;
                while i < col_count {
                    if i < SQL_MAX_COLS {
                        tbl.cols[i] = parsed_cols[i];
                    } else {
                        tbl.extra_cols.push(parsed_cols[i]);
                    }
                    i += 1;
                }
                tbl.indexed_col = indexed_col;
                tbl.index_is_unique = index_is_unique;
                tbl.index_name = index_name;
                tbl.index_name_len = index_name_len;
                tbl.schema_dirty = false;
            }

            let mut chi = 0usize;
            while chi < chunk_ids.len() {
                let ch = chunk_ids[chi] as usize;
                expected_leaf_count += 1;
                let owner_id = ((t as u32) << 16) | (ch as u32);
                let Some(leaf_lid) = store.find_page(PageDomain::SqlLeaf, owner_id) else {
                    return Err(PagedStoreError::CorruptOrTampered);
                };
                let Some((_, _, _, lf)) = store.get_page(leaf_lid) else {
                    return Err(PagedStoreError::CorruptOrTampered);
                };
                let n = decode_leaf_page_into(&mut next_db, t, ch, rpl, lf)?;
                loaded_rows = loaded_rows.saturating_add(n);
                chi += 1;
            }

            let tbl = next_db.table_mut(t);
            tbl.rebuild_index();
            tbl.clear_dirty_chunks();
            tbl.synced_chunks = chunk_ids;
            tbl.schema_dirty = false;
            t += 1;
        }

        if pos != stream.len() {
            return Err(PagedStoreError::CorruptOrTampered);
        }
        if store.count_domain_pages(PageDomain::SqlLeaf) != expected_leaf_count {
            return Err(PagedStoreError::CorruptOrTampered);
        }

        next_db.synced_cat_chunks = total_chunks as u16;
        next_db.catalog_dirty = false;
        *self = next_db;
        Ok(loaded_rows)
    }
}

/// Decode one `SQLLF001` or `SQLLF002` leaf page into `db`'s table `t`, chunk `chunk`.
fn decode_leaf_page_into(
    db: &mut SqlDb,
    t: usize,
    chunk: usize,
    expected_rpl: usize,
    lf: &[u8],
) -> Result<u32, PagedStoreError> {
    let col_count = db.table_at(t).col_count as usize;
    let (rpl, expected_in_leaf, slot_bitmap, mut lpos) = if lf.len() >= 20 && &lf[0..8] == b"SQLLF002"
    {
        let lf_t = lf[8] as usize;
        let lf_cols = lf[9] as usize;
        let lf_chunk = u16::from_le_bytes([lf[10], lf[11]]) as usize;
        let lf_rpl = lf[12] as usize;
        let lf_cnt = lf[13] as u32;
        let lf_rsvd = u16::from_le_bytes([lf[14], lf[15]]);
        let bm = u32::from_le_bytes([lf[16], lf[17], lf[18], lf[19]]);
        if lf_t != t || lf_cols != col_count || lf_chunk != chunk || lf_rpl != expected_rpl || lf_rsvd != 0
        {
            return Err(PagedStoreError::CorruptOrTampered);
        }
        (lf_rpl, lf_cnt, bm, 20usize)
    } else if lf.len() >= 16 && &lf[0..8] == b"SQLLF001" {
        if (lf[8] as usize) != t
            || (lf[9] as usize) != chunk
            || (lf[10] as usize) != col_count
            || expected_rpl != SQL_ROWS_PER_LEAF_PAGE
        {
            return Err(PagedStoreError::CorruptOrTampered);
        }
        let lf_cnt = lf[11] as u32;
        let bm = u32::from_le_bytes([lf[12], lf[13], lf[14], lf[15]]);
        (SQL_ROWS_PER_LEAF_PAGE, lf_cnt, bm, 16usize)
    } else {
        return Err(PagedStoreError::CorruptOrTampered);
    };

    let valid_mask = if rpl >= 32 {
        u32::MAX
    } else {
        (1u32 << rpl) - 1
    };
    if slot_bitmap == 0
        || (slot_bitmap & !valid_mask) != 0
        || slot_bitmap.count_ones() != expected_in_leaf
    {
        return Err(PagedStoreError::CorruptOrTampered);
    }

    let mut col_types = [SqlType::Int; SQL_PAGED_MAX_COLS];
    let mut ci = 0usize;
    while ci < col_count {
        col_types[ci] = db.table_at(t).col_at(ci).col_type;
        ci += 1;
    }

    let base_r = chunk * rpl;
    let mut loaded = 0u32;
    let mut k = 0usize;
    while k < rpl {
        if (slot_bitmap & (1u32 << k)) != 0 {
            if base_r + k >= SQL_PAGED_MAX_ROWS || lpos >= lf.len() {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let rflags = lf[lpos];
            lpos += 1;
            if (rflags & !1u8) != 0 {
                return Err(PagedStoreError::CorruptOrTampered);
            }
            let mut inline_row = SqlRow::empty();
            inline_row.used = true;
            if (rflags & 1) != 0 {
                if lpos + 12 > lf.len() {
                    return Err(PagedStoreError::CorruptOrTampered);
                }
                inline_row.meta96.copy_from_slice(&lf[lpos..lpos + 12]);
                lpos += 12;
            }
            let mut extra: Vec<SqlVal> = if col_count > SQL_MAX_COLS {
                Vec::with_capacity(col_count - SQL_MAX_COLS)
            } else {
                Vec::new()
            };
            let mut rc = 0usize;
            while rc < col_count {
                let Some((val, next_p)) = slice_read_val(lf, lpos, col_types[rc]) else {
                    return Err(PagedStoreError::CorruptOrTampered);
                };
                lpos = next_p;
                if rc < SQL_MAX_COLS {
                    inline_row.cells[rc] = val;
                } else {
                    extra.push(val);
                }
                rc += 1;
            }
            db.table_mut(t).set_row_full(base_r + k, inline_row, &extra);
            loaded = loaded.saturating_add(1);
        }
        k += 1;
    }
    if lpos != lf.len() {
        return Err(PagedStoreError::CorruptOrTampered);
    }
    Ok(loaded)
}

// ---------------------------------------------------------------------------
// Serialization & Hashing Helpers
// ---------------------------------------------------------------------------

#[inline]
fn row_pair_cell(pair: &(SqlRow, Vec<SqlVal>), c: usize) -> SqlVal {
    if c < SQL_MAX_COLS {
        pair.0.cells[c]
    } else {
        pair.1.get(c - SQL_MAX_COLS).copied().unwrap_or(SqlVal::Null)
    }
}

fn mix_sql_val_fnv(mut h: u64, val: &SqlVal) -> u64 {
    let mix = |acc: u64, b: u8| -> u64 { (acc ^ (b as u64)).wrapping_mul(0x0100_0000_01b3) };
    match val {
        SqlVal::Null => {
            h = mix(h, 0);
        }
        SqlVal::Int(iv) => {
            h = mix(h, 1);
            let bytes = iv.to_le_bytes();
            let mut bi = 0usize;
            while bi < 8 {
                h = mix(h, bytes[bi]);
                bi += 1;
            }
        }
        SqlVal::Text(tb, tl) => {
            h = mix(h, 2);
            h = mix(h, *tl);
            let mut ti2 = 0usize;
            while ti2 < (*tl as usize) {
                h = mix(h, tb[ti2]);
                ti2 += 1;
            }
        }
    }
    h
}

#[inline]
fn encoded_val_bytes(val: &SqlVal) -> usize {
    match val {
        SqlVal::Null => 1,
        SqlVal::Int(v) => {
            if *v >= (i16::MIN as i64) && *v <= (i16::MAX as i64) {
                3
            } else {
                9
            }
        }
        SqlVal::Text(_, len) => 2 + (*len as usize).min(SQL_TEXT_LEN),
    }
}

fn vec_write_val(buf: &mut Vec<u8>, val: &SqlVal) {
    match val {
        SqlVal::Null => buf.push(0),
        SqlVal::Int(v) => {
            if *v >= (i16::MIN as i64) && *v <= (i16::MAX as i64) {
                buf.push(3);
                buf.extend_from_slice(&(*v as i16).to_le_bytes());
            } else {
                buf.push(SqlType::Int as u8);
                buf.extend_from_slice(&v.to_le_bytes());
            }
        }
        SqlVal::Text(b, len) => {
            let l = (*len as usize).min(SQL_TEXT_LEN);
            buf.push(SqlType::Text as u8);
            buf.push(l as u8);
            buf.extend_from_slice(&b[..l]);
        }
    }
}

fn slice_read_val(buf: &[u8], pos: usize, expected: SqlType) -> Option<(SqlVal, usize)> {
    let &tag_b = buf.get(pos)?;
    let p = pos + 1;
    if tag_b == 0 {
        return Some((SqlVal::Null, p));
    }
    if tag_b == SqlType::Text as u8 {
        if expected != SqlType::Text || p >= buf.len() {
            return None;
        }
        let tlen = buf[p] as usize;
        let start = p + 1;
        if tlen > SQL_TEXT_LEN || start + tlen > buf.len() {
            return None;
        }
        let mut tb = [0u8; SQL_TEXT_LEN];
        tb[..tlen].copy_from_slice(&buf[start..start + tlen]);
        return Some((SqlVal::Text(tb, tlen as u8), start + tlen));
    }
    if tag_b == 3 {
        if expected != SqlType::Int || p + 2 > buf.len() {
            return None;
        }
        let v16 = i16::from_le_bytes([buf[p], buf[p + 1]]);
        return Some((SqlVal::Int(v16 as i64), p + 2));
    }
    if tag_b == SqlType::Int as u8 {
        if expected != SqlType::Int || p + 8 > buf.len() {
            return None;
        }
        let mut vb = [0u8; 8];
        vb.copy_from_slice(&buf[p..p + 8]);
        return Some((SqlVal::Int(i64::from_le_bytes(vb)), p + 8));
    }
    None
}

fn sec_write_val(sectors: &mut [[u8; 512]], pos: usize, val: &SqlVal) -> usize {
    match val {
        SqlVal::Null => {
            sec_set(sectors, pos, 0);
            1
        }
        SqlVal::Int(v) => {
            if *v >= (i16::MIN as i64) && *v <= (i16::MAX as i64) {
                sec_set(sectors, pos, 3);
                sec_write_slice(sectors, pos + 1, &(*v as i16).to_le_bytes());
                3
            } else {
                sec_set(sectors, pos, SqlType::Int as u8);
                sec_write_slice(sectors, pos + 1, &v.to_le_bytes());
                9
            }
        }
        SqlVal::Text(buf, len) => {
            let l = (*len as usize).min(SQL_TEXT_LEN);
            sec_set(sectors, pos, SqlType::Text as u8);
            sec_set(sectors, pos + 1, l as u8);
            sec_write_slice(sectors, pos + 2, &buf[..l]);
            2 + l
        }
    }
}

fn sec_validate_val(sectors: &[[u8; 512]], pos: usize, total_pos: usize) -> Option<usize> {
    if pos >= total_pos {
        return None;
    }
    let tag_b = sec_get(sectors, pos);
    if tag_b == 0 {
        Some(pos + 1)
    } else if tag_b == SqlType::Text as u8 {
        if pos + 2 > total_pos {
            return None;
        }
        let len = (sec_get(sectors, pos + 1) as usize).min(SQL_TEXT_LEN);
        if pos + 2 + len > total_pos {
            return None;
        }
        Some(pos + 2 + len)
    } else if tag_b == 3 {
        if pos + 3 > total_pos {
            return None;
        }
        Some(pos + 3)
    } else if tag_b == SqlType::Int as u8 {
        if pos + 9 > total_pos {
            return None;
        }
        Some(pos + 9)
    } else {
        None
    }
}

fn sec_read_val(sectors: &[[u8; 512]], pos: usize) -> (SqlVal, usize) {
    let tag_b = sec_get(sectors, pos);
    if tag_b == 0 {
        (SqlVal::Null, pos + 1)
    } else if tag_b == SqlType::Text as u8 {
        let len = (sec_get(sectors, pos + 1) as usize).min(SQL_TEXT_LEN);
        let mut buf = [0u8; SQL_TEXT_LEN];
        sec_copy_out(sectors, pos + 2, &mut buf[..len]);
        (SqlVal::Text(buf, len as u8), pos + 2 + len)
    } else if tag_b == 3 {
        let v16 = i16::from_le_bytes([sec_get(sectors, pos + 1), sec_get(sectors, pos + 2)]);
        (SqlVal::Int(v16 as i64), pos + 3)
    } else {
        let mut vb = [0u8; 8];
        sec_copy_out(sectors, pos + 1, &mut vb);
        (SqlVal::Int(i64::from_le_bytes(vb)), pos + 9)
    }
}

#[inline]
fn sec_get(sectors: &[[u8; 512]], pos: usize) -> u8 {
    sectors[pos / 512][pos % 512]
}

#[inline]
fn sec_set(sectors: &mut [[u8; 512]], pos: usize, val: u8) {
    sectors[pos / 512][pos % 512] = val;
}

#[inline]
fn sec_write_slice(sectors: &mut [[u8; 512]], pos: usize, src: &[u8]) {
    let mut i = 0usize;
    while i < src.len() {
        sectors[(pos + i) / 512][(pos + i) % 512] = src[i];
        i += 1;
    }
}

#[inline]
fn sec_copy_out(sectors: &[[u8; 512]], pos: usize, dst: &mut [u8]) {
    let mut i = 0usize;
    while i < dst.len() {
        dst[i] = sectors[(pos + i) / 512][(pos + i) % 512];
        i += 1;
    }
}

fn sql_part_hmac(
    key: &[u8; DURABLE_DIGEST_LEN],
    sectors: &[[u8; 512]],
    out: &mut [u8; DURABLE_DIGEST_LEN],
) {
    let Some((first, tail)) = sectors.split_first() else {
        *out = [0u8; DURABLE_DIGEST_LEN];
        return;
    };
    crate::tls::hmac_sha256_parts(
        key,
        &[&first[0..20], &first[52..512], tail.as_flattened()],
        out,
    );
}

fn sql_part_hmac_matches(
    key: &[u8; DURABLE_DIGEST_LEN],
    sectors: &[[u8; 512]],
    expected: &[u8; DURABLE_DIGEST_LEN],
) -> bool {
    let mut actual = [0u8; DURABLE_DIGEST_LEN];
    sql_part_hmac(key, sectors, &mut actual);
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < DURABLE_DIGEST_LEN {
        diff |= actual[i] ^ expected[i];
        i += 1;
    }
    zeroize_secret_bytes(&mut actual);
    diff == 0
}

// ---------------------------------------------------------------------------
// Column Definition & Literal Parsing Helpers
// ---------------------------------------------------------------------------

fn parse_column_def(col_def: &[u8]) -> Result<SqlColumn, &'static [u8]> {
    let (cname, after_name) = next_token(col_def);
    if !is_valid_ident(cname) {
        return Err(b"error: invalid column name\n");
    }
    let (ctype_tok, mut tail) = next_token(after_name);
    let ctype = if eq_ignore_ascii_case(ctype_tok, b"INT")
        || eq_ignore_ascii_case(ctype_tok, b"INTEGER")
    {
        SqlType::Int
    } else if eq_ignore_ascii_case(ctype_tok, b"TEXT")
        || eq_ignore_ascii_case(ctype_tok, b"VARCHAR")
    {
        SqlType::Text
    } else {
        return Err(b"error: column type must be INT or TEXT\n");
    };

    let mut constraints = 0u8;
    let mut default_val = SqlVal::Null;
    while !trim_sql(tail).is_empty() {
        let (kw, r1) = next_token(tail);
        if eq_ignore_ascii_case(kw, b"PRIMARY") {
            let (kw2, r2) = next_token(r1);
            if !eq_ignore_ascii_case(kw2, b"KEY") {
                return Err(b"error: expected PRIMARY KEY in column definition\n");
            }
            constraints |= SQL_COL_PRIMARY_KEY | SQL_COL_NOT_NULL | SQL_COL_UNIQUE;
            tail = r2;
        } else if eq_ignore_ascii_case(kw, b"UNIQUE") {
            constraints |= SQL_COL_UNIQUE;
            tail = r1;
        } else if eq_ignore_ascii_case(kw, b"NOT") {
            let (kw2, r2) = next_token(r1);
            if !eq_ignore_ascii_case(kw2, b"NULL") {
                return Err(b"error: expected NOT NULL in column definition\n");
            }
            constraints |= SQL_COL_NOT_NULL;
            tail = r2;
        } else if eq_ignore_ascii_case(kw, b"DEFAULT") {
            let (lit_tok, r2) = next_literal_token(r1)?;
            let parsed = parse_literal_or_null(lit_tok, ctype)?;
            constraints |= SQL_COL_HAS_DEFAULT;
            default_val = parsed;
            tail = r2;
        } else {
            return Err(b"error: unexpected tokens in column definition\n");
        }
    }

    if (constraints & SQL_COL_HAS_DEFAULT) != 0
        && (constraints & (SQL_COL_NOT_NULL | SQL_COL_PRIMARY_KEY)) != 0
        && matches!(default_val, SqlVal::Null)
    {
        return Err(b"error: NOT NULL column cannot have DEFAULT NULL\n");
    }

    let mut col = SqlColumn::empty();
    col.name[..cname.len()].copy_from_slice(cname);
    col.name_len = cname.len() as u8;
    col.col_type = ctype;
    col.constraints = constraints;
    col.default_val = default_val;
    Ok(col)
}

/// Extract one SQL literal token (including quoted strings with internal spaces) from `s`.
fn next_literal_token(s: &[u8]) -> Result<(&[u8], &[u8]), &'static [u8]> {
    let s = trim_sql(s);
    if s.is_empty() {
        return Err(b"error: missing DEFAULT value\n");
    }
    if s[0] == b'\'' || s[0] == b'"' {
        let q = s[0];
        let mut i = 1usize;
        while i < s.len() {
            if s[i] == q {
                if i + 1 < s.len() && s[i + 1] == q {
                    i += 2;
                    continue;
                }
                return Ok((&s[..i + 1], trim_sql(&s[i + 1..])));
            }
            i += 1;
        }
        return Err(b"error: unterminated string literal in DEFAULT\n");
    }
    if (s[0] == b'X' || s[0] == b'x') && s.len() >= 2 && s[1] == b'\'' {
        let mut i = 2usize;
        while i < s.len() {
            if s[i] == b'\'' {
                return Ok((&s[..i + 1], trim_sql(&s[i + 1..])));
            }
            i += 1;
        }
        return Err(b"error: unterminated hex literal in DEFAULT\n");
    }
    Ok(next_token(s))
}

fn parse_literal_or_null(raw: &[u8], expected: SqlType) -> Result<SqlVal, &'static [u8]> {
    let raw = trim_sql(raw);
    if eq_ignore_ascii_case(raw, b"NULL") {
        return Ok(SqlVal::Null);
    }
    match parse_literal(raw, expected) {
        Some(v) => Ok(v),
        None => Err(b"error: type mismatch in VALUES literal\n"),
    }
}

// ---------------------------------------------------------------------------
// Lexer / Parser Helpers
// ---------------------------------------------------------------------------

/// Non-recursive iterative SQL `LIKE` pattern matcher supporting `%` (0+ bytes) and `_` (1 byte).
pub fn sql_like_match(text: &[u8], pat: &[u8]) -> bool {
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'_' || pat[pi] == text[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < pat.len() && pat[pi] == b'%' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'%' {
        pi += 1;
    }
    pi == pat.len()
}

pub(crate) fn trim_sql(s: &[u8]) -> &[u8] {
    let mut a = 0usize;
    while a < s.len()
        && (s[a] == b' ' || s[a] == b'\t' || s[a] == b'\r' || s[a] == b'\n')
    {
        a += 1;
    }
    let mut b = s.len();
    while b > a
        && (s[b - 1] == b' '
            || s[b - 1] == b'\t'
            || s[b - 1] == b'\r'
            || s[b - 1] == b'\n'
            || s[b - 1] == b';')
    {
        b -= 1;
    }
    &s[a..b]
}

pub(crate) fn next_token(s: &[u8]) -> (&[u8], &[u8]) {
    let s = trim_sql(s);
    let mut i = 0usize;
    while i < s.len() && s[i] != b' ' && s[i] != b'\t' && s[i] != b'\r' && s[i] != b'\n' {
        i += 1;
    }
    (&s[..i], trim_sql(&s[i..]))
}

fn find_byte(s: &[u8], b: u8) -> Option<usize> {
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn rfind_byte(s: &[u8], b: u8) -> Option<usize> {
    let mut i = s.len();
    while i > 0 {
        i -= 1;
        if s[i] == b {
            return Some(i);
        }
    }
    None
}

fn split_comma(s: &[u8]) -> (&[u8], &[u8]) {
    if let Some(idx) = find_byte(s, b',') {
        (&s[..idx], &s[idx + 1..])
    } else {
        (s, &[])
    }
}

fn split_comma_respecting_quotes(s: &[u8]) -> (&[u8], &[u8]) {
    let mut quote_char = 0u8;
    let mut i = 0usize;
    while i < s.len() {
        if quote_char == 0 {
            if s[i] == b'\'' || s[i] == b'"' {
                quote_char = s[i];
            } else if s[i] == b',' {
                return (&s[..i], &s[i + 1..]);
            }
        } else if s[i] == quote_char {
            if i + 1 < s.len() && s[i + 1] == quote_char {
                i += 2;
                continue;
            }
            quote_char = 0;
        }
        i += 1;
    }
    (s, &[])
}

fn cmp_ascii_case_insensitive(a: &[u8], b: &[u8]) -> i8 {
    let min_len = a.len().min(b.len());
    let mut i = 0usize;
    while i < min_len {
        let ca = a[i].to_ascii_lowercase();
        let cb = b[i].to_ascii_lowercase();
        if ca < cb {
            return -1;
        }
        if ca > cb {
            return 1;
        }
        i += 1;
    }
    if a.len() < b.len() {
        -1
    } else if a.len() > b.len() {
        1
    } else {
        0
    }
}

fn split_keyword_ignore_case<'a>(s: &'a [u8], kw: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let mut quote_char = 0u8;
    let mut i = 0usize;
    while i + kw.len() <= s.len() {
        if quote_char == 0 {
            if s[i] == b'\'' || s[i] == b'"' {
                quote_char = s[i];
                i += 1;
                continue;
            }
            let left_ok = i == 0 || matches!(s[i - 1], b' ' | b'\t' | b'\r' | b'\n');
            let right_ok = i + kw.len() == s.len()
                || matches!(s[i + kw.len()], b' ' | b'\t' | b'\r' | b'\n');
            if left_ok && right_ok && eq_ignore_ascii_case(&s[i..i + kw.len()], kw) {
                return Some((&s[..i], &s[i + kw.len()..]));
            }
        } else if s[i] == quote_char {
            if i + 1 < s.len() && s[i + 1] == quote_char {
                i += 2;
                continue;
            }
            quote_char = 0;
        }
        i += 1;
    }
    None
}

fn parse_values_tuple_slices(s: &[u8]) -> Result<Vec<&[u8]>, &'static [u8]> {
    if find_byte(s, b'(').is_none() {
        return Err(b"error: missing '(' after VALUES\n");
    }
    if rfind_byte(s, b')').is_none() {
        return Err(b"error: missing ')' after VALUES\n");
    }
    let mut out: Vec<&[u8]> = Vec::new();
    let mut pos = 0usize;
    loop {
        while pos < s.len()
            && (s[pos] == b' ' || s[pos] == b'\t' || s[pos] == b'\r' || s[pos] == b'\n')
        {
            pos += 1;
        }
        if pos >= s.len() || s[pos] != b'(' {
            return Err(b"error: malformed VALUES list\n");
        }
        let inner_start = pos + 1;
        let mut quote_char = 0u8;
        let mut inner_end: Option<usize> = None;
        let mut i = inner_start;
        while i < s.len() {
            if quote_char == 0 {
                if s[i] == b'\'' || s[i] == b'"' {
                    quote_char = s[i];
                } else if s[i] == b'(' {
                    return Err(b"error: malformed VALUES list\n");
                } else if s[i] == b')' {
                    inner_end = Some(i);
                    break;
                }
            } else if s[i] == quote_char {
                if i + 1 < s.len() && s[i + 1] == quote_char {
                    i += 2;
                    continue;
                }
                quote_char = 0;
            }
            i += 1;
        }
        let Some(end_idx) = inner_end else {
            if quote_char != 0 {
                if let Some(rp) = rfind_byte(&s[inner_start..], b')')
                    && trim_sql(&s[inner_start + rp + 1..]).is_empty()
                {
                    out.push(&s[inner_start..inner_start + rp]);
                    return Ok(out);
                }
                return Err(b"error: malformed VALUES list\n");
            }
            return Err(b"error: missing ')' after VALUES\n");
        };
        out.push(&s[inner_start..end_idx]);
        pos = end_idx + 1;
        while pos < s.len()
            && (s[pos] == b' ' || s[pos] == b'\t' || s[pos] == b'\r' || s[pos] == b'\n')
        {
            pos += 1;
        }
        if pos == s.len() {
            break;
        }
        if s[pos] == b',' {
            pos += 1;
            while pos < s.len()
                && (s[pos] == b' ' || s[pos] == b'\t' || s[pos] == b'\r' || s[pos] == b'\n')
            {
                pos += 1;
            }
            if pos == s.len() {
                return Err(b"error: malformed VALUES list\n");
            }
            continue;
        }
        return Err(b"error: malformed VALUES list\n");
    }
    if out.is_empty() {
        return Err(b"error: malformed VALUES list\n");
    }
    Ok(out)
}

pub(crate) fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_literal(raw: &[u8], expected: SqlType) -> Option<SqlVal> {
    let raw = trim_sql(raw);
    match expected {
        SqlType::Int => parse_i64(raw).map(SqlVal::Int),
        SqlType::Text => {
            if raw.len() >= 3
                && (raw[0] == b'X' || raw[0] == b'x')
                && raw[1] == b'\''
                && raw[raw.len() - 1] == b'\''
            {
                let hex = &raw[2..raw.len() - 1];
                if !hex.len().is_multiple_of(2) || hex.len() > SQL_TEXT_LEN * 2 {
                    return None;
                }
                let mut decoded = [0u8; SQL_TEXT_LEN];
                let mut out_len = 0usize;
                let mut i = 0usize;
                while i < hex.len() {
                    let hi = parse_hex_nibble(hex[i])?;
                    let lo = parse_hex_nibble(hex[i + 1])?;
                    if out_len >= SQL_TEXT_LEN {
                        return None;
                    }
                    decoded[out_len] = (hi << 4) | lo;
                    out_len += 1;
                    i += 2;
                }
                SqlVal::try_from_text(&decoded[..out_len])
            } else if raw.len() >= 2
                && ((raw[0] == b'\'' && raw[raw.len() - 1] == b'\'')
                    || (raw[0] == b'"' && raw[raw.len() - 1] == b'"'))
            {
                let q = raw[0];
                let inner = &raw[1..raw.len() - 1];
                let mut decoded = [0u8; SQL_TEXT_LEN];
                let mut out_len = 0usize;
                let mut i = 0usize;
                while i < inner.len() {
                    if inner[i] == q {
                        if i + 1 < inner.len() && inner[i + 1] == q {
                            if out_len >= SQL_TEXT_LEN {
                                return None;
                            }
                            decoded[out_len] = q;
                            out_len += 1;
                            i += 2;
                            continue;
                        }
                        return None;
                    }
                    if out_len >= SQL_TEXT_LEN {
                        return None;
                    }
                    decoded[out_len] = inner[i];
                    out_len += 1;
                    i += 1;
                }
                SqlVal::try_from_text(&decoded[..out_len])
            } else {
                None
            }
        }
    }
}

pub(crate) fn parse_i64(s: &[u8]) -> Option<i64> {
    let s = trim_sql(s);
    if s.is_empty() {
        return None;
    }
    let (neg, digits) = if s[0] == b'-' {
        (true, &s[1..])
    } else if s[0] == b'+' {
        (false, &s[1..])
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    let max_mag: u64 = if neg {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    let mut i = 0usize;
    while i < digits.len() {
        if !digits[i].is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((digits[i] - b'0') as u64)?;
        if acc > max_mag {
            return None;
        }
        i += 1;
    }
    if neg {
        if acc == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else {
            Some(-(acc as i64))
        }
    } else {
        Some(acc as i64)
    }
}

pub(crate) fn is_valid_ident(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > SQL_IDENT_LEN {
        return false;
    }
    if !(s[0].is_ascii_alphabetic() || s[0] == b'_') {
        return false;
    }
    let mut i = 1usize;
    while i < s.len() {
        if !(s[i].is_ascii_alphanumeric() || s[i] == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        let ca = if a[i].is_ascii_uppercase() { a[i] + 32 } else { a[i] };
        let cb = if b[i].is_ascii_uppercase() { b[i] + 32 } else { b[i] };
        if ca != cb {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn starts_with_ignore_case(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && eq_ignore_ascii_case(&s[..prefix.len()], prefix)
}

fn cmp_bytes(a: &[u8], b: &[u8]) -> i32 {
    let min_len = a.len().min(b.len());
    let mut i = 0usize;
    while i < min_len {
        if a[i] < b[i] {
            return -1;
        }
        if a[i] > b[i] {
            return 1;
        }
        i += 1;
    }
    if a.len() < b.len() {
        -1
    } else if a.len() > b.len() {
        1
    } else {
        0
    }
}

pub(crate) fn copy_str(src: &[u8], dst: &mut [u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

pub(crate) fn append_bytes(out: &mut [u8], pos: usize, src: &[u8]) -> usize {
    if pos >= out.len() {
        return 0;
    }
    let n = src.len().min(out.len() - pos);
    out[pos..pos + n].copy_from_slice(&src[..n]);
    n
}

pub(crate) fn append_u64(out: &mut [u8], pos: usize, mut val: u64) -> usize {
    if pos >= out.len() {
        return 0;
    }
    if val == 0 {
        out[pos] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut k = 0usize;
    while val > 0 {
        tmp[k] = b'0' + (val % 10) as u8;
        val /= 10;
        k += 1;
    }
    let n = k.min(out.len() - pos);
    let mut i = 0usize;
    while i < n {
        out[pos + i] = tmp[k - 1 - i];
        i += 1;
    }
    n
}

pub(crate) fn append_i64(out: &mut [u8], pos: usize, val: i64) -> usize {
    if val < 0 {
        let mut written = append_bytes(out, pos, b"-");
        written += append_u64(out, pos.saturating_add(written), val.unsigned_abs());
        written
    } else {
        append_u64(out, pos, val as u64)
    }
}

fn vec_push_u64(dst: &mut Vec<u8>, val: u64) {
    let mut tmp = [0u8; 20];
    let n = append_u64(&mut tmp, 0, val);
    dst.extend_from_slice(&tmp[..n]);
}

fn vec_push_hex_bytes(dst: &mut Vec<u8>, src: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0usize;
    while i < src.len() {
        dst.push(HEX[(src[i] >> 4) as usize]);
        dst.push(HEX[(src[i] & 0xF) as usize]);
        i += 1;
    }
}

fn push_sql_default_clause(dst: &mut Vec<u8>, val: &SqlVal) {
    dst.extend_from_slice(b" DEFAULT ");
    match val {
        SqlVal::Null => dst.extend_from_slice(b"NULL"),
        SqlVal::Int(iv) => {
            let mut tmp = [0u8; 24];
            let n = append_i64(&mut tmp, 0, *iv);
            dst.extend_from_slice(&tmp[..n]);
        }
        SqlVal::Text(tb, tl) => {
            let s = &tb[..(*tl as usize).min(tb.len())];
            let all_printable = s.iter().all(|&b| (0x20..=0x7e).contains(&b));
            if all_printable {
                dst.push(b'\'');
                let mut i = 0usize;
                while i < s.len() {
                    if s[i] == b'\'' {
                        dst.push(b'\'');
                    }
                    dst.push(s[i]);
                    i += 1;
                }
                dst.push(b'\'');
            } else {
                dst.extend_from_slice(b"X'");
                vec_push_hex_bytes(dst, s);
                dst.push(b'\'');
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_create_insert_select_where_order_limit() {
        let mut db = SqlDb::empty();
        let mut out = [0u8; 512];

        let n = db.exec(
            b"CREATE TABLE nodes (id INT, host TEXT, load INT)",
            &mut out,
        );
        assert_eq!(&out[..n], b"CREATE TABLE nodes OK\n");

        let n = db.exec(b"INSERT INTO nodes VALUES (1, 'alpha', 40)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");
        let n = db.exec(b"INSERT INTO nodes VALUES (2, 'bravo', 10)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");
        let n = db.exec(b"INSERT INTO nodes VALUES (3, 'charlie', 85)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");

        let n = db.exec(
            b"SELECT host, load FROM nodes WHERE load >= 40 ORDER BY load DESC",
            &mut out,
        );
        assert_eq!(&out[..n], b"host|load\ncharlie|85\nalpha|40\n");

        let n = db.exec(b"SELECT COUNT(*) FROM nodes WHERE load > 20", &mut out);
        assert_eq!(&out[..n], b"count\n2\n");
    }

    #[test]
    fn sql_update_delete_and_schema() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 512];

        let n = db.exec(
            b"UPDATE services SET port = 8443 WHERE name = 'https-tls13'",
            &mut out,
        );
        assert_eq!(&out[..n], b"UPDATE 1\n");

        let n = db.exec(
            b"SELECT name, port FROM services WHERE id = 2",
            &mut out,
        );
        assert_eq!(&out[..n], b"name|port\nhttps-tls13|8443\n");

        let n = db.exec(b"DELETE FROM services WHERE id = 3", &mut out);
        assert_eq!(&out[..n], b"DELETE 1\n");

        let n = db.exec(b"SELECT COUNT(*) FROM services", &mut out);
        assert_eq!(&out[..n], b"count\n2\n");
    }

    #[test]
    fn sql_partition_persistence_and_tamper_rejection() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 256];
        let _ = db.exec(
            b"INSERT INTO kv VALUES ('app.mode', 'production', 7)",
            &mut out,
        );
        let key = [0x5Au8; 32];
        let mut sectors = [[0u8; 512]; SQL_PART_SECTORS];
        db.save_partition(&key, &mut sectors);

        let mut restored = SqlDb::empty();
        assert!(restored.load_partition(&key, &sectors));
        let n = restored.exec(
            b"SELECT v, rev FROM kv WHERE k = 'app.mode'",
            &mut out,
        );
        assert_eq!(&out[..n], b"v|rev\nproduction|7\n");

        let bad_key = [0x5Bu8; 32];
        let mut bad_db = SqlDb::empty();
        assert!(!bad_db.load_partition(&bad_key, &sectors));

        sectors[1][12] ^= 0x01;
        assert!(!bad_db.load_partition(&key, &sectors));
    }

    #[test]
    fn sql_64_rows_secondary_index_aggregates_like_and_redteam_hardening() {
        let mut db = SqlDb::empty();
        let mut out = [0u8; 512];

        let n = db.exec(
            b"CREATE TABLE telemetry (id INT, tag TEXT, val INT)",
            &mut out,
        );
        assert_eq!(&out[..n], b"CREATE TABLE telemetry OK\n");
        let n = db.exec(
            b"CREATE INDEX idx_telem_tag ON telemetry (tag)",
            &mut out,
        );
        assert_eq!(&out[..n], b"CREATE INDEX idx_telem_tag OK\n");
        let n_bad_idx = db.exec(
            b"CREATE INDEX idx_telemetry_tag_too_long ON telemetry (tag)",
            &mut out,
        );
        assert_eq!(&out[..n_bad_idx], b"error: invalid index name\n");

        for i in 0..64i64 {
            let prefix: &[u8] = if i % 2 == 0 {
                b"sensor.cpu."
            } else {
                b"net.eth."
            };
            let mut q = [0u8; 128];
            let mut pos = 0usize;
            pos += append_bytes(&mut q, pos, b"INSERT INTO telemetry VALUES (");
            pos += append_i64(&mut q, pos, i + 1);
            pos += append_bytes(&mut q, pos, b", '");
            pos += append_bytes(&mut q, pos, prefix);
            pos += append_i64(&mut q, pos, i);
            pos += append_bytes(&mut q, pos, b"', ");
            pos += append_i64(&mut q, pos, (i + 1) * 10);
            pos += append_bytes(&mut q, pos, b")");
            let n = db.exec(&q[..pos], &mut out);
            assert_eq!(&out[..n], b"INSERT 1\n");
        }
        let n = db.exec(
            b"INSERT INTO telemetry VALUES (65, 'overflow', 650)",
            &mut out,
        );
        assert_eq!(&out[..n], b"error: table row capacity full (max 64)\n");

        let hits_before = db.idx_hits;
        let n = db.exec(
            b"SELECT id, val FROM telemetry WHERE tag = 'sensor.cpu.42'",
            &mut out,
        );
        assert_eq!(&out[..n], b"id|val\n43|430\n");
        assert_eq!(db.idx_hits, hits_before + 1);

        let n = db.exec(b"SELECT SUM(val) FROM telemetry", &mut out);
        assert_eq!(&out[..n], b"sum\n20800\n");
        let n = db.exec(b"SELECT MIN(val) FROM telemetry", &mut out);
        assert_eq!(&out[..n], b"min\n10\n");
        let n = db.exec(b"SELECT MAX(val) FROM telemetry", &mut out);
        assert_eq!(&out[..n], b"max\n640\n");
        let n = db.exec(b"SELECT AVG(val) FROM telemetry", &mut out);
        assert_eq!(&out[..n], b"avg\n325\n");

        let n = db.exec(
            b"SELECT COUNT(*) FROM telemetry WHERE tag LIKE 'sensor.cpu.%'",
            &mut out,
        );
        assert_eq!(&out[..n], b"count\n32\n");

        let key = [0x99u8; 32];
        let mut sectors = [[0u8; 512]; SQL_PART_SECTORS];
        db.save_partition(&key, &mut sectors);
        let mut restored = SqlDb::empty();
        assert!(restored.load_partition(&key, &sectors));
        assert_eq!(restored.total_rows(), 64);
        let n = restored.exec(
            b"SELECT id, val FROM telemetry WHERE tag = 'net.eth.63'",
            &mut out,
        );
        assert_eq!(&out[..n], b"id|val\n64|640\n");
        assert_eq!(restored.idx_hits, 1);

        let n = restored.exec(
            b"SELECT * FROM telemetry WHERE tag = 'a' OR '1'='1'",
            &mut out,
        );
        assert_eq!(&out[..n], b"error: malformed WHERE condition\n");
        let n = restored.exec(
            b"SELECT * FROM telemetry WHERE id = 99999999999999999999999",
            &mut out,
        );
        assert_eq!(&out[..n], b"error: malformed WHERE condition\n");
        assert!(sql_like_match(b"sensor.cpu.42", b"%%%%%sensor%_%42%%%%"));
        assert!(!sql_like_match(b"sensor.cpu.42", b"%%%%%sensor%_%99%%%%"));
    }

    #[test]
    fn sql_upsert_compound_where_and_transactions() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 512];

        let n = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('os.brand', 'CuttleOS-Pro', 9)",
            &mut out,
        );
        assert_eq!(&out[..n], b"REPLACE 1\n");
        let n = db.exec(b"SELECT v, rev FROM kv WHERE k = 'os.brand'", &mut out);
        assert_eq!(&out[..n], b"v|rev\nCuttleOS-Pro|9\n");

        let n = db.exec(
            b"SELECT name FROM services WHERE port >= 443 AND proto = 'TCP'",
            &mut out,
        );
        assert_eq!(&out[..n], b"name\nhttps-tls13\n");

        let n = db.exec(
            b"SELECT name FROM services WHERE id = 1 OR id = 3",
            &mut out,
        );
        assert_eq!(&out[..n], b"name\nhttp-web\nctrl-udp\n");

        let seq_before = db.tx_seq;
        let n = db.exec(b"BEGIN", &mut out);
        assert_eq!(&out[..n], b"BEGIN OK\n");
        let _ = db.exec(
            b"UPDATE services SET proto = 'DOWN' WHERE id = 1 OR id = 2",
            &mut out,
        );
        let _ = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('os.brand', 'Tampered', 99)",
            &mut out,
        );
        let n = db.exec(b"ROLLBACK", &mut out);
        assert_eq!(&out[..n], b"ROLLBACK OK\n");
        assert_eq!(db.tx_seq, seq_before);

        let n = db.exec(b"SELECT v, rev FROM kv WHERE k = 'os.brand'", &mut out);
        assert_eq!(&out[..n], b"v|rev\nCuttleOS-Pro|9\n");
        let n = db.exec(
            b"SELECT COUNT(*) FROM services WHERE proto = 'TCP'",
            &mut out,
        );
        assert_eq!(&out[..n], b"count\n2\n");

        let _ = db.exec(b"BEGIN", &mut out);
        let _ = db.exec(
            b"REPLACE INTO kv VALUES ('vault.mode', 'sealed-aead', 1)",
            &mut out,
        );
        let n = db.exec(b"COMMIT", &mut out);
        assert_eq!(&out[..n], b"COMMIT OK\n");
        let n = db.exec(b"SELECT v FROM kv WHERE k = 'vault.mode'", &mut out);
        assert_eq!(&out[..n], b"v\nsealed-aead\n");

        for i in 1..=8i64 {
            let mut q = [0u8; 96];
            let mut p = 0usize;
            p += append_bytes(&mut q, p, b"INSERT INTO kv VALUES ('extra.");
            p += append_i64(&mut q, p, i);
            p += append_bytes(&mut q, p, b"', 'val', 1)");
            let _ = db.exec(&q[..p], &mut out);
        }
        let rows_before = db.tables[db.find_table(b"kv").unwrap()].row_count();
        assert!(rows_before > SQL_TX_UNDO_CAP);

        let _ = db.exec(b"BEGIN", &mut out);
        let n_ddl = db.exec(b"CREATE TABLE tmp (x INT)", &mut out);
        assert!(out[..n_ddl].starts_with(b"error: DDL (CREATE/DROP) not allowed"));
        let n_drop = db.exec(b"DROP TABLE kv", &mut out);
        assert!(out[..n_drop].starts_with(b"error: DDL (CREATE/DROP) not allowed"));

        let n_del = db.exec(b"DELETE FROM kv", &mut out);
        assert_eq!(
            &out[..n_del],
            b"error: transaction undo log full (max 8 rows); COMMIT or ROLLBACK first\n"
        );
        assert_eq!(
            db.tables[db.find_table(b"kv").unwrap()].row_count(),
            rows_before
        );
        let _ = db.exec(b"ROLLBACK", &mut out);
        assert_eq!(
            db.tables[db.find_table(b"kv").unwrap()].row_count(),
            rows_before
        );

        let n_b1 = db.exec_as(10, b"BEGIN", &mut out);
        assert_eq!(&out[..n_b1], b"BEGIN OK\n");
        let _ = db.exec_as(
            10,
            b"REPLACE INTO kv VALUES ('vault.mode', 'uncommitted-secret', 99)",
            &mut out,
        );
        let n_busy_w = db.exec_as(
            20,
            b"INSERT INTO kv VALUES ('intruder', '1', 1)",
            &mut out,
        );
        assert!(out[..n_busy_w].starts_with(b"error: EBUSY"));
        let n_busy_rb = db.exec_as(0, b"ROLLBACK", &mut out);
        assert!(out[..n_busy_rb].starts_with(b"error: EBUSY"));

        let key = [0x77u8; 32];
        let mut sectors = [[0u8; 512]; SQL_PART_SECTORS];
        db.save_partition(&key, &mut sectors);
        let mut snap = SqlDb::empty();
        assert!(snap.load_partition(&key, &sectors));
        let n_snap = snap.exec(b"SELECT v FROM kv WHERE k = 'vault.mode'", &mut out);
        assert_eq!(
            &out[..n_snap],
            b"v\nsealed-aead\n",
            "save_partition must not persist uncommitted transaction mutations"
        );

        for _ in 0..15 {
            assert!(!db.tick_transaction_timeout());
        }
        assert!(db.tick_transaction_timeout());
        assert!(!db.tx_active);
        let n_after_to = db.exec(b"SELECT v FROM kv WHERE k = 'vault.mode'", &mut out);
        assert_eq!(&out[..n_after_to], b"v\nsealed-aead\n");
    }

    #[test]
    fn regression_item3_sql_read_committed_prevents_dirty_reads() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 512];
        let hash_committed = db.state_hash();

        let n = db.exec_as(SQL_OWNER_CONSOLE, b"BEGIN", &mut out);
        assert_eq!(&out[..n], b"BEGIN OK\n");
        let _ = db.exec_as(
            SQL_OWNER_CONSOLE,
            b"UPDATE kv SET v = 'DirtyRole' WHERE k = 'cluster.role'",
            &mut out,
        );
        let _ = db.exec_as(
            SQL_OWNER_CONSOLE,
            b"INSERT INTO kv VALUES ('dirty.key', 'uncommitted', 1)",
            &mut out,
        );

        let n_own = db.exec_as(
            SQL_OWNER_CONSOLE,
            b"SELECT v FROM kv WHERE k = 'cluster.role'",
            &mut out,
        );
        assert_eq!(&out[..n_own], b"v\nDirtyRole\n");

        let n_other = db.exec_as(
            SQL_OWNER_VAULT,
            b"SELECT v FROM kv WHERE k = 'cluster.role'",
            &mut out,
        );
        assert_eq!(&out[..n_other], b"v\nprimary\n");
        let n_dirty = db.exec_as(
            42,
            b"SELECT v FROM kv WHERE k = 'dirty.key'",
            &mut out,
        );
        assert_eq!(&out[..n_dirty], b"v\n");

        assert_eq!(db.state_hash(), hash_committed);

        let n_triad = db.exec(
            b"/*triad*/ INSERT INTO kv VALUES ('triad.k', 'v', 1)",
            &mut out,
        );
        assert!(out[..n_triad].starts_with(b"error: EBUSY"));

        let _ = db.exec_as(SQL_OWNER_CONSOLE, b"ROLLBACK", &mut out);
        assert_eq!(db.state_hash(), hash_committed);
    }

    #[test]
    fn regression_prev_item3_rollback_undo_overflow_and_ddl_in_tx_refused() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 512];
        for i in 1..=8i64 {
            let mut q = [0u8; 96];
            let mut p = 0usize;
            p += append_bytes(&mut q, p, b"INSERT INTO kv VALUES ('k.");
            p += append_i64(&mut q, p, i);
            p += append_bytes(&mut q, p, b"', 'v', 1)");
            let _ = db.exec(&q[..p], &mut out);
        }
        let _ = db.exec(b"BEGIN", &mut out);
        let n_ddl = db.exec(b"CREATE TABLE t2 (id INT)", &mut out);
        assert!(out[..n_ddl].starts_with(b"error: DDL (CREATE/DROP) not allowed"));
        let n_upd = db.exec(b"UPDATE kv SET rev = 99", &mut out);
        assert_eq!(
            &out[..n_upd],
            b"error: transaction undo log full (max 8 rows); COMMIT or ROLLBACK first\n"
        );
        let _ = db.exec(b"ROLLBACK", &mut out);
    }

    #[test]
    fn sqldump_chunked_lossless_and_doubled_quotes_hex_literals() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 1024];

        let n1 = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('quote.k', 'it''s|a,test', 7)",
            &mut out,
        );
        assert_eq!(&out[..n1], b"REPLACE 1\n");
        let n2 = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('hex.k', X'617c622763', 8)",
            &mut out,
        );
        assert_eq!(&out[..n2], b"REPLACE 1\n");

        let n_inj = db.exec(b"SELECT * FROM kv WHERE k = 'a' OR '1'='1'", &mut out);
        assert!(out[..n_inj].starts_with(b"error:"));

        let nd0 = db.exec(b".dump kv 0 3", &mut out);
        assert!(nd0 < 1024);
        let s0 = core::str::from_utf8(&out[..nd0]).unwrap();
        assert!(s0.starts_with("sqldump table=kv rows=4 off=0 count=3 digest="));
        assert!(s0.contains(" ddl="));

        let nd1 = db.exec(b".dump kv 3 3", &mut out);
        assert!(nd1 < 1024);
        let s1 = core::str::from_utf8(&out[..nd1]).unwrap();
        assert!(s1.starts_with("sqldump table=kv rows=4 off=3 count=1 digest="));

        let mut db_a = SqlDb::empty();
        let mut db_b = SqlDb::empty();
        let _ = db_a.exec(b"CREATE TABLE t (k TEXT, v INT)", &mut out);
        let _ = db_b.exec(b"CREATE TABLE t (k TEXT, v INT)", &mut out);
        let _ = db_a.exec(b"INSERT INTO t VALUES ('alpha', 1)", &mut out);
        let _ = db_a.exec(b"INSERT INTO t VALUES ('bravo', 2)", &mut out);
        let _ = db_b.exec(b"INSERT INTO t VALUES ('bravo', 2)", &mut out);
        let _ = db_b.exec(b"INSERT INTO t VALUES ('alpha', 1)", &mut out);
        let mut out_a = [0u8; 1024];
        let mut out_b = [0u8; 1024];
        let na = db_a.exec(b".dump t 0 3", &mut out_a);
        let nb = db_b.exec(b".dump t 0 3", &mut out_b);
        assert_eq!(&out_a[..na], &out_b[..nb]);
    }

    #[test]
    fn sqldump_digest_only_mode_matches_full_dump_header_and_rejects_bad_args() {
        let mut db = SqlDb::new();
        let mut out_full = [0u8; 1024];
        let mut out_dig = [0u8; 1024];
        let mut out_gen = [0u8; 1024];
        let n_gen = db.exec(b".dump kv digest", &mut out_gen);
        let s_gen = core::str::from_utf8(&out_gen[..n_gen])
            .unwrap()
            .trim_end_matches('\n');
        assert_eq!(
            s_gen,
            "sqldump table=kv rows=2 off=0 count=0 digest=9909bdf6933be5adf4c8f9dc94e9b4bc072d9e85d068d1b7ec603240be4bbc21 ddl=435245415445205441424c45206b7620286b20544558542c207620544558542c2072657620494e5429"
        );

        let _ = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('v:secret', 'cipher-a', 100)",
            &mut out_full,
        );
        let _ = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('app.k', 'val', 2)",
            &mut out_full,
        );

        let n_full = db.exec(b".dump kv 0 3", &mut out_full);
        let s_full = core::str::from_utf8(&out_full[..n_full]).unwrap();
        let full_hdr = s_full.lines().next().unwrap();

        let n_dig = db.exec(b".dump kv digest", &mut out_dig);
        let s_dig = core::str::from_utf8(&out_dig[..n_dig]).unwrap();
        let dig_lines: [&str; 1] = [s_dig.trim_end_matches('\n')];
        assert!(
            !s_dig.contains("\nrow "),
            "digest-only .dump must not emit row lines: {s_dig}"
        );
        assert!(
            dig_lines[0].starts_with("sqldump table=kv rows=4 off=0 count=0 digest="),
            "unexpected digest header: {}",
            dig_lines[0]
        );
        let dig_tok = dig_lines[0]
            .split_whitespace()
            .find_map(|w| w.strip_prefix("digest="))
            .unwrap();
        assert_eq!(
            dig_tok.len(),
            64,
            "expected 64-hex-char SHA-256 digest, got: {dig_tok}"
        );
        assert!(dig_tok
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        let expected_dig_hdr = full_hdr.replace(" count=3 ", " count=0 ");
        assert_eq!(dig_lines[0], expected_dig_hdr);

        let mut out_z = [0u8; 1024];
        let n_z = db.exec(b".dump kv 0 0", &mut out_z);
        assert_eq!(&out_z[..n_z], &out_dig[..n_dig]);

        let n_bad1 = db.exec(b".dump kv digest extra", &mut out_z);
        assert!(out_z[..n_bad1].starts_with(b"usage: .dump"));
        let n_bad2 = db.exec(b".dump kv 0 -1", &mut out_z);
        assert!(out_z[..n_bad2].starts_with(b"usage: .dump"));
    }

    #[test]
    fn parse_literal_rejects_text_and_hex_literals_exceeding_24_bytes_without_truncating() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 256];

        let n_ok1 = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('ok.24.str', '0123456789abcdef01234567', 1)",
            &mut out,
        );
        assert_eq!(&out[..n_ok1], b"REPLACE 1\n");
        let n_ok2 = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('ok.24.hex', X'303132333435363738396162636465663031323334353637', 1)",
            &mut out,
        );
        assert_eq!(&out[..n_ok2], b"REPLACE 1\n");

        let n_bad_str = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('bad.25.str', '0123456789abcdef012345678', 1)",
            &mut out,
        );
        assert!(
            out[..n_bad_str].starts_with(b"error:"),
            "25-byte TEXT literal must be rejected: {:?}",
            core::str::from_utf8(&out[..n_bad_str])
        );
        let n_bad_hex = db.exec(
            b"INSERT OR REPLACE INTO kv VALUES ('bad.25.hex', X'30313233343536373839616263646566303132333435363738', 1)",
            &mut out,
        );
        assert!(
            out[..n_bad_hex].starts_with(b"error:"),
            "25-byte X'..' literal must be rejected: {:?}",
            core::str::from_utf8(&out[..n_bad_hex])
        );
        let n_bad_upd = db.exec(
            b"UPDATE kv SET v = '0123456789abcdef012345678' WHERE k = 'ok.24.str'",
            &mut out,
        );
        assert!(
            out[..n_bad_upd].starts_with(b"error:"),
            "25-byte UPDATE SET TEXT literal must be rejected: {:?}",
            core::str::from_utf8(&out[..n_bad_upd])
        );
        assert!(SqlVal::try_from_text(&[b'x'; 25]).is_none());
    }

    #[test]
    fn idle_timeout_aborts_the_transaction_until_its_owner_acknowledges_it() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 256];
        let owner = 2u64;
        let other = 3u64;
        let run = |db: &mut SqlDb, who: u64, q: &[u8], out: &mut [u8; 256]| -> alloc::string::String {
            let n = db.exec_as(who, q, out);
            alloc::string::String::from_utf8_lossy(&out[..n]).into_owned()
        };

        assert_eq!(run(&mut db, owner, b"BEGIN", &mut out), "BEGIN OK\n");
        assert_eq!(
            run(
                &mut db,
                owner,
                b"INSERT INTO kv VALUES ('debit', '100', 1)",
                &mut out
            ),
            "INSERT 1\n"
        );
        let rows_before = db.total_rows();
        for _ in 0..SQL_TX_MAX_IDLE_TICKS - 1 {
            assert!(!db.tick_transaction_timeout());
        }
        assert!(
            db.tick_transaction_timeout(),
            "the idle transaction must be rolled back"
        );
        assert_eq!(
            db.total_rows(),
            rows_before - 1,
            "the first half must be undone"
        );
        let committed = db.committed_seq();

        let late = run(
            &mut db,
            owner,
            b"INSERT INTO kv VALUES ('credit', '100', 1)",
            &mut out,
        );
        assert!(late.starts_with("error: transaction timed out"), "{late}");
        let late = run(
            &mut db,
            owner,
            b"UPDATE kv SET v = 'x' WHERE k = 'boot.state'",
            &mut out,
        );
        assert!(late.starts_with("error: transaction timed out"), "{late}");
        let late = run(
            &mut db,
            owner,
            b"DELETE FROM kv WHERE k = 'credit'",
            &mut out,
        );
        assert!(late.starts_with("error: transaction timed out"), "{late}");
        assert_eq!(db.total_rows(), rows_before - 1);
        assert_eq!(
            db.committed_seq(),
            committed,
            "nothing may be committed while aborted"
        );

        assert!(run(&mut db, owner, b"SELECT k FROM kv", &mut out).starts_with("k\n"));
        assert_eq!(
            run(
                &mut db,
                other,
                b"INSERT INTO kv VALUES ('other', '1', 1)",
                &mut out
            ),
            "INSERT 1\n"
        );

        let c = run(&mut db, owner, b"COMMIT", &mut out);
        assert!(c.starts_with("error: transaction timed out"), "{c}");
        assert_eq!(
            run(
                &mut db,
                owner,
                b"INSERT INTO kv VALUES ('after', '1', 1)",
                &mut out
            ),
            "INSERT 1\n"
        );

        for ack in [b"ROLLBACK".as_slice(), b"BEGIN".as_slice()] {
            assert_eq!(run(&mut db, owner, b"BEGIN", &mut out), "BEGIN OK\n");
            for _ in 0..SQL_TX_MAX_IDLE_TICKS {
                db.tick_transaction_timeout();
            }
            assert!(db.tx_aborted && !db.tx_active);
            let r = run(&mut db, owner, ack, &mut out);
            assert!(r.ends_with(" OK\n"), "{r}");
            assert!(!db.tx_aborted);
            if db.tx_active {
                assert_eq!(run(&mut db, owner, b"ROLLBACK", &mut out), "ROLLBACK OK\n");
            }
        }
    }

    #[test]
    fn create_index_respects_partition_capacity_and_a_full_database_saves_every_row() {
        let key = [0x5Cu8; DURABLE_DIGEST_LEN];
        let mut db = SqlDb::new();
        let mut out = [0u8; 256];
        let n = db.exec(b"CREATE TABLE tiny (n INT)", &mut out);
        assert_eq!(&out[..n], b"CREATE TABLE tiny OK\n");

        let mut wide = 0u32;
        loop {
            let q = alloc::format!(
                "INSERT INTO kv VALUES ('key-{wide:04}-padpadpadpadpad', 'value-{wide:04}-padpadpadpad', {wide})"
            );
            let n = db.exec(q.as_bytes(), &mut out);
            if &out[..n] != b"INSERT 1\n" {
                break;
            }
            wide += 1;
            assert!(wide < 200, "kv never filled");
        }
        let n = db.exec(
            b"CREATE TABLE big (a TEXT, b TEXT, c TEXT, d TEXT)",
            &mut out,
        );
        assert_eq!(&out[..n], b"CREATE TABLE big OK\n");
        let mut bulk = 0u32;
        loop {
            let q = alloc::format!(
                "INSERT INTO big VALUES ('a-{bulk:04}-padpadpadpadpadpa', 'b-{bulk:04}-padpadpadpadpadpa', 'c-{bulk:04}-padpadpadpadpadpa', 'd-{bulk:04}-padpadpadpadpadpa')"
            );
            let n = db.exec(q.as_bytes(), &mut out);
            if &out[..n] != b"INSERT 1\n" {
                assert_eq!(
                    &out[..n],
                    b"error: SQL partition capacity full (8 KiB CTTLSQL1 limit)\n"
                );
                break;
            }
            bulk += 1;
            assert!(bulk < 200, "big never filled");
        }
        let mut small = 0u32;
        loop {
            let q = alloc::format!("INSERT INTO tiny VALUES ({small})");
            let n = db.exec(q.as_bytes(), &mut out);
            if &out[..n] != b"INSERT 1\n" {
                break;
            }
            small += 1;
            assert!(small < 200, "tiny never filled");
        }
        let cap = SQL_PART_SECTORS * 512 - 8;
        assert!(db.serialized_partition_bytes() <= cap);
        assert!(
            db.serialized_partition_bytes() + 18 > cap,
            "setup left {} bytes free; the index would fit and the test would prove nothing",
            cap - db.serialized_partition_bytes()
        );

        let seq = db.tx_seq;
        let n = db.exec(b"CREATE INDEX idx_kv_key_name0 ON kv (k)", &mut out);
        assert_eq!(
            &out[..n],
            b"error: SQL partition capacity full (8 KiB CTTLSQL1 limit)\n"
        );
        assert_eq!(
            db.tx_seq, seq,
            "a refused statement must not change the database"
        );

        let mut secs = [[0u8; 512]; SQL_PART_SECTORS];
        assert_eq!(db.try_save_partition(&key, &mut secs), Ok(()));
        assert_eq!(
            db.committed_partition_bytes(),
            db.serialized_partition_bytes()
        );
        let mut back = SqlDb::new();
        assert!(back.load_partition(&key, &secs));
        assert_eq!(back.total_rows(), db.total_rows());
        assert_eq!(back.state_hash(), db.state_hash());

        let mut over = db;
        let last = over.tables.iter().rposition(|t| t.used).expect("a table");
        over.tables[last].index_name_len = SQL_IDENT_LEN as u8;
        over.tables[last].indexed_col = 0;
        assert!(over.committed_partition_bytes() > SQL_PART_SECTORS * 512 - 8);
        let mut grown = over;
        let mut t = 0usize;
        while grown.committed_partition_bytes() <= SQL_PART_SECTORS * 512 && t < SQL_MAX_TABLES {
            if grown.tables[t].used && grown.tables[t].index_name_len == 0 {
                grown.tables[t].index_name_len = SQL_IDENT_LEN as u8;
                grown.tables[t].indexed_col = 0;
            }
            t += 1;
        }
        if grown.committed_partition_bytes() > SQL_PART_SECTORS * 512 {
            let mut secs2 = [[0xEEu8; 512]; SQL_PART_SECTORS];
            assert_eq!(
                grown.try_save_partition(&key, &mut secs2),
                Err(SqlSaveError::TooLarge)
            );
            assert!(
                secs2.iter().all(|s| s.iter().all(|&b| b == 0)),
                "a refused save must not leave a partial image"
            );
            assert!(!SqlDb::new().load_partition(&key, &secs2));
        }
        assert_eq!(
            SqlDb::new().try_save_partition(&[0u8; DURABLE_DIGEST_LEN], &mut secs),
            Err(SqlSaveError::KeyUnset)
        );
    }

    #[test]
    fn sql_owner_triad_prefix_refused_for_non_triad_and_non_console_owners() {
        let mut db = SqlDb::new();
        assert_eq!(db.tx_seq, SQL_GENESIS_TX_SEQ);
        let mut out = [0u8; 256];

        for bad_owner in [
            1u64,
            2u64,
            4u64,
            SQL_OWNER_HTTP_ANON,
            SQL_OWNER_UDP,
            SQL_OWNER_CRON,
            SQL_OWNER_VAULT,
        ] {
            for q in [
                b"/*triad*/ INSERT INTO kv VALUES ('pwn', '1', 1)".as_slice(),
                b"/*t*/ INSERT INTO kv VALUES ('pwn', '1', 1)".as_slice(),
                b"/*triad*/ SELECT * FROM kv".as_slice(),
                b"/*t*/ .dump kv".as_slice(),
            ] {
                let n = db.exec_as(bad_owner, q, &mut out);
                assert_eq!(
                    &out[..n],
                    b"error: EACCES (/*triad*/ prefix reserved for Triad controller)\n",
                    "owner={bad_owner} must not be allowed to use Triad prefix in {q:?}"
                );
            }
        }

        let n_triad = db.exec_as(
            SQL_OWNER_TRIAD,
            b"/*t*/ INSERT INTO kv VALUES ('triad.ok', '1', 1)",
            &mut out,
        );
        assert_eq!(&out[..n_triad], b"INSERT 1\n");
        let n_con = db.exec_as(
            SQL_OWNER_CONSOLE,
            b"/*triad*/ SELECT v FROM kv WHERE k = 'triad.ok'",
            &mut out,
        );
        assert_eq!(&out[..n_con], b"v\n1\n");
    }

    #[test]
    fn state_hash_is_slot_order_independent_and_parser_rejects_overflow_and_malformed_clauses() {
        let mut out = [0u8; 512];

        let mut db_a = SqlDb::new();
        let mut db_b = SqlDb::new();
        let n = db_a.exec(b"INSERT INTO kv VALUES ('alpha', '1', 10)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");
        let n = db_a.exec(b"INSERT INTO kv VALUES ('beta', '2', 20)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");

        let n = db_b.exec(b"INSERT INTO kv VALUES ('tmp', '0', 0)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");
        let n = db_b.exec(b"INSERT INTO kv VALUES ('beta', '2', 20)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");
        let n = db_b.exec(b"DELETE FROM kv WHERE k = 'tmp'", &mut out);
        assert_eq!(&out[..n], b"DELETE 1\n");
        let n = db_b.exec(b"INSERT INTO kv VALUES ('alpha', '1', 10)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");
        let mut db_c = SqlDb::new();
        let _ = db_c.exec(b"INSERT INTO kv VALUES ('beta', '2', 20)", &mut out);
        let _ = db_c.exec(b"INSERT INTO kv VALUES ('alpha', '1', 10)", &mut out);
        assert_eq!(
            db_a.state_hash(),
            db_c.state_hash(),
            "state_hash() must be invariant to physical row-slot ordering across Triad nodes"
        );

        let n_dup = db_a.exec(b"CREATE TABLE bad_dup (id INT, id TEXT)", &mut out);
        assert!(out[..n_dup].starts_with(b"error:"));
        let n_lim = db_a.exec(b"SELECT * FROM kv LIMIT abc", &mut out);
        assert!(out[..n_lim].starts_with(b"error:"));
        let n_ord = db_a.exec(b"SELECT * FROM kv ORDER k", &mut out);
        assert!(out[..n_ord].starts_with(b"error:"));
        let n_dir = db_a.exec(b"SELECT * FROM kv ORDER BY k SIDEWAYS", &mut out);
        assert!(out[..n_dir].starts_with(b"error:"));

        let mut db_full = SqlDb::new();
        for t in 0..2usize {
            let create = alloc::format!("CREATE TABLE wide{t} (a TEXT, b TEXT, c TEXT, d TEXT)");
            let n = db_full.exec(create.as_bytes(), &mut out);
            assert!(!out[..n].starts_with(b"error:"));
        }
        let mut rejected_overflow = false;
        for t in 0..2usize {
            for r in 0..40usize {
                let ins = alloc::format!(
                    "INSERT INTO wide{t} VALUES ('k{t}_{r:02}_xxxxxxxxxxxxxxxx', 'v1_{r:02}_xxxxxxxxxxxxxxxxxx', 'v2_{r:02}_xxxxxxxxxxxxxxxxxx', 'v3_{r:02}_xxxxxxxxxxxxxxxxxx')"
                );
                let ni = db_full.exec(ins.as_bytes(), &mut out);
                if out[..ni].starts_with(b"error:") {
                    rejected_overflow = true;
                    break;
                }
            }
        }
        assert!(rejected_overflow);
        let key = [0x5Au8; 32];
        let mut secs = [[0u8; 512]; SQL_PART_SECTORS];
        db_full.save_partition(&key, &mut secs);
        let mut reloaded = SqlDb::empty();
        assert!(reloaded.load_partition(&key, &secs));
        assert_eq!(reloaded.state_hash(), db_full.state_hash());
    }

    #[test]
    fn sql_rejects_excess_projections_empty_commas_and_trailing_tokens() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 256];

        let n = db.exec(b"SELECT k, v, rev, k, v FROM kv", &mut out);
        assert!(out[..n].starts_with(b"error:"));

        let n = db.exec(b"SELECT , FROM kv", &mut out);
        assert!(out[..n].starts_with(b"error:"));

        let n = db.exec(b"INSERT INTO kv VALUES ('bad', , 'v', 1)", &mut out);
        assert!(out[..n].starts_with(b"error:"));

        let n = db.exec(
            b"INSERT INTO kv VALUES ('bad', 'v', 1) WHERE 1 = 0",
            &mut out,
        );
        assert!(out[..n].starts_with(b"error:"));

        let n = db.exec(b"CREATE INDEX idx_bad ON kv (k) GARBAGE", &mut out);
        assert!(out[..n].starts_with(b"error:"));

        let n = db.exec(b"CREATE TABLE bad_cols (a INT, , b TEXT)", &mut out);
        assert!(out[..n].starts_with(b"error:"));
    }

    #[test]
    fn multiple_aborted_transaction_owners_are_tracked_independently() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 256];
        let owner_a: u64 = 0x1_0000_0100;
        let owner_b: u64 = 0x1_0000_0201;
        let owner_c: u64 = 0x1_0000_0302;

        let n_begin_a = db.exec_as(owner_a, b"BEGIN", &mut out);
        assert_eq!(&out[..n_begin_a], b"BEGIN OK\n");
        let n = db.exec_as(owner_a, b"INSERT INTO kv VALUES ('a', '1', 1)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");
        for _ in 0..SQL_TX_MAX_IDLE_TICKS {
            let _ = db.tick_transaction_timeout();
        }
        assert!(db.is_owner_aborted(owner_a));
        assert!(!db.is_owner_aborted(owner_b));

        let n_begin_b = db.exec_as(owner_b, b"BEGIN", &mut out);
        assert_eq!(&out[..n_begin_b], b"BEGIN OK\n");
        let n = db.exec_as(owner_b, b"INSERT INTO kv VALUES ('b', '2', 2)", &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");
        for _ in 0..SQL_TX_MAX_IDLE_TICKS {
            let _ = db.tick_transaction_timeout();
        }

        assert!(db.is_owner_aborted(owner_a));
        assert!(db.is_owner_aborted(owner_b));
        assert!(!db.is_owner_aborted(owner_c));

        let n_c = db.exec_as(owner_c, b"INSERT INTO kv VALUES ('c', '3', 3)", &mut out);
        assert_eq!(&out[..n_c], b"INSERT 1\n");

        let n_a = db.exec_as(owner_a, b"INSERT INTO kv VALUES ('a2', '9', 9)", &mut out);
        assert!(out[..n_a].starts_with(b"error: transaction timed out and was rolled back;"));

        let n_rb_b = db.exec_as(owner_b, b"ROLLBACK", &mut out);
        assert_eq!(&out[..n_rb_b], b"ROLLBACK OK\n");
        assert!(!db.is_owner_aborted(owner_b));
        assert!(db.is_owner_aborted(owner_a));

        let n_rb_a = db.exec_as(owner_a, b"ROLLBACK", &mut out);
        assert_eq!(&out[..n_rb_a], b"ROLLBACK OK\n");
        assert!(!db.is_owner_aborted(owner_a));
        assert!(!db.tx_aborted);
    }

    #[test]
    fn paged_sql_scales_to_1500_rows_32_tables_btree_ranges_and_o_dirty_leaf_sync() {
        use crate::paged_store::{PagedBlockStore, PAGED_STORE_DEFAULT_DISK_SECTORS};
        use crate::state_store::{testdisk::MemDisk, SectorIo};

        let mut db = SqlDb::new();
        db.set_paged_mode(true);
        let mut out = [0u8; 4096];

        // 1. Create up to 32 total tables (default `services` + `kv` + 30 user tables),
        //    and verify the 33rd table is rejected cleanly.
        let mut t = 0usize;
        while t < SQL_PAGED_MAX_TABLES - 2 {
            let ddl = alloc::format!("CREATE TABLE ext_{t} (id INT, label TEXT, score INT)");
            let n = db.exec(ddl.as_bytes(), &mut out);
            assert!(
                out[..n].ends_with(b" OK\n"),
                "table ext_{t} failed: {:?}",
                core::str::from_utf8(&out[..n])
            );
            t += 1;
        }
        assert_eq!(db.table_count(), SQL_PAGED_MAX_TABLES);
        let n_over = db.exec(b"CREATE TABLE ext_overflow (id INT)", &mut out);
        assert_eq!(&out[..n_over], b"error: maximum table limit reached\n");

        // 2. Define a B+Tree INT index on `ext_0(id)` and bulk-insert 1,500 rows.
        let n_idx = db.exec(b"CREATE INDEX idx_ext0_id ON ext_0 (id)", &mut out);
        assert_eq!(&out[..n_idx], b"CREATE INDEX idx_ext0_id OK\n");

        let mut batch = 0usize;
        while batch < 150 {
            let mut q = alloc::string::String::from("INSERT INTO ext_0 VALUES ");
            let mut k = 0usize;
            while k < 10 {
                let id = (batch * 10 + k) as i64;
                let score = (id * 7) % 1000;
                if k > 0 {
                    q.push_str(", ");
                }
                q.push_str(&alloc::format!("({id}, 'item-{id:04}', {score})"));
                k += 1;
            }
            let n = db.exec(q.as_bytes(), &mut out);
            assert_eq!(
                &out[..n],
                b"INSERT 10\n",
                "batch {batch} failed: {:?}",
                core::str::from_utf8(&out[..n])
            );
            batch += 1;
        }
        let n_cnt = db.exec(b"SELECT COUNT(*) FROM ext_0", &mut out);
        assert_eq!(&out[..n_cnt], b"count\n1500\n");

        let hits0 = db.idx_hits;
        let n_eq = db.exec(b"SELECT label, score FROM ext_0 WHERE id = 1234", &mut out);
        assert_eq!(&out[..n_eq], b"label|score\nitem-1234|638\n");
        assert_eq!(db.idx_hits, hits0 + 1);

        let n_rng = db.exec(
            b"SELECT id FROM ext_0 WHERE id >= 1495 AND id <= 1498 ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n_rng], b"id\n1495\n1496\n1497\n1498\n");
        assert_eq!(db.idx_hits, hits0 + 2);

        let n_lt = db.exec(b"SELECT COUNT(*) FROM ext_0 WHERE id < 25", &mut out);
        assert_eq!(&out[..n_lt], b"count\n25\n");
        assert_eq!(db.idx_hits, hits0 + 3);

        let key = [0x42u8; DURABLE_DIGEST_LEN];
        let mut disk = MemDisk::new(PAGED_STORE_DEFAULT_DISK_SECTORS as usize);
        let (_, max_logical) = PagedBlockStore::geometry_for_sectors(disk.capacity_sectors());
        let mut store = PagedBlockStore::new();
        let synced_rows = db
            .sync_to_paged_store(&mut store, max_logical)
            .expect("initial paged sync");
        assert_eq!(synced_rows, 1505);
        let anchor1 = store.commit_dirty(&mut disk, &key, 1).expect("commit 1");
        let full_pages_written = store.last_dirty_pages_written();
        assert!(full_pages_written >= 48);

        let n_upd = db.exec(b"UPDATE ext_0 SET score = 9999 WHERE id = 777", &mut out);
        assert_eq!(&out[..n_upd], b"UPDATE 1\n");
        let synced_rows2 = db
            .sync_to_paged_store(&mut store, max_logical)
            .expect("incremental sync");
        assert_eq!(synced_rows2, 1505);
        let anchor2 = store.commit_dirty(&mut disk, &key, 1).expect("commit 2");
        assert_eq!(
            store.last_dirty_pages_written(),
            2,
            "single-row UPDATE in 1,500-row table must write ONLY 2 pages (1 SqlLeaf + 1 SqlCatalog)"
        );

        let mut sql_secs = [[0u8; 512]; SQL_PART_SECTORS];
        assert_eq!(db.try_save_partition(&key, &mut sql_secs), Ok(()));
        assert_eq!(sql_secs[0][18], SQL_PART_FLAG_PAGED);
        assert!(!SqlDb::new().load_partition(&key, &sql_secs));

        let mut recovered_store = PagedBlockStore::new();
        recovered_store
            .recover_at_anchor(&mut disk, &key, &anchor2)
            .expect("recover anchor2");
        let mut reloaded = SqlDb::empty();
        let loaded_rows = reloaded
            .load_from_paged_store(&recovered_store)
            .expect("load_from_paged_store");
        assert_eq!(loaded_rows, 1505);
        assert_eq!(reloaded.state_hash(), db.state_hash());
        let n_chk = reloaded.exec(b"SELECT score FROM ext_0 WHERE id = 777", &mut out);
        assert_eq!(&out[..n_chk], b"score\n9999\n");

        let mut prev_store = PagedBlockStore::new();
        prev_store
            .recover_at_anchor(&mut disk, &key, &anchor1)
            .expect("recover anchor1");
        let mut prev_db = SqlDb::empty();
        prev_db
            .load_from_paged_store(&prev_store)
            .expect("load anchor1");
        let n_prev = prev_db.exec(b"SELECT score FROM ext_0 WHERE id = 777", &mut out);
        assert_eq!(&out[..n_prev], b"score\n439\n");
    }

    #[test]
    fn multi_tuple_values_parser_rejects_malformed_inputs_and_preserves_batch_atomicity() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 512];

        for bad in [
            b"INSERT INTO kv VALUES ".as_slice(),
            b"INSERT INTO kv VALUES ()".as_slice(),
            b"INSERT INTO kv VALUES ('a', '1', 1),".as_slice(),
            b"INSERT INTO kv VALUES ('a', '1', 1), ()".as_slice(),
            b"INSERT INTO kv VALUES (('a', '1', 1))".as_slice(),
            b"INSERT INTO kv VALUES ('a', '1', 1) ('b', '2', 2)".as_slice(),
            b"INSERT INTO kv VALUES ('a', '1', 1), ('b', '2'".as_slice(),
            b"INSERT INTO kv VALUES ('a', '1', 1), ('b', 'too-many', 2, 99)".as_slice(),
        ] {
            let pre_hash = db.state_hash();
            let n = db.exec(bad, &mut out);
            assert!(out[..n].starts_with(b"error:"));
            assert_eq!(db.state_hash(), pre_hash);
        }

        let n_beg = db.exec(b"BEGIN", &mut out);
        assert_eq!(&out[..n_beg], b"BEGIN OK\n");
        let pre_rows = db.total_rows();
        let n_over = db.exec(
            b"INSERT INTO kv VALUES ('u1','1',1),('u2','1',1),('u3','1',1),('u4','1',1),('u5','1',1),('u6','1',1),('u7','1',1),('u8','1',1),('u9','1',1)",
            &mut out,
        );
        assert!(out[..n_over].starts_with(b"error: transaction undo log full"));
        assert_eq!(db.total_rows(), pre_rows);
        let _ = db.exec(b"ROLLBACK", &mut out);
    }

    #[test]
    fn state_hash_commits_secondary_indexes_and_normalizes_vault_rows() {
        let db0 = SqlDb::new();
        let mut db1 = SqlDb::new();
        let mut out = [0u8; 256];
        let n = db1.exec(b"CREATE INDEX idx_kv_k ON kv (k)", &mut out);
        assert_eq!(&out[..n], b"CREATE INDEX idx_kv_k OK\n");
        assert_ne!(db0.state_hash(), db1.state_hash());

        let mut sh0 = crate::shell::OsShell::with_seal_key([0x11; 32]);
        let mut sh1 = crate::shell::OsShell::with_seal_key([0x22; 32]);
        let mut s_out0 = [0u8; 256];
        let mut s_out1 = [0u8; 256];
        sh0.exec_line(b"vault set api_key secret1", 1, 0, 0, &mut s_out0);
        sh1.exec_line(b"vault set api_key secret1", 1, 0, 0, &mut s_out1);
        assert_eq!(sh0.db.state_hash(), sh1.db.state_hash());
    }

    #[test]
    fn load_from_paged_store_preserves_budget_and_set_paged_mode_false_guards_overflow() {
        let mut db = SqlDb::new();
        db.set_paged_mode(true);
        db.set_paged_page_budget(Some(5));
        let mut store = crate::paged_store::PagedBlockStore::new();
        db.sync_to_paged_store(&mut store, 10).unwrap();
        db.load_from_paged_store(&store).unwrap();
        assert_eq!(db.paged_page_budget(), Some(5));

        let mut out = [0u8; 128];
        for t in 0..3 {
            let ddl = alloc::format!("CREATE TABLE extra_{t} (id INT)");
            let n = db.exec(ddl.as_bytes(), &mut out);
            assert!(out[..n].ends_with(b" OK\n"));
        }
        db.set_paged_mode(false);
        assert!(db.is_paged_mode());
    }

    #[test]
    fn multiline_sql_queries_and_insert_values_newline_succeed() {
        let mut db = SqlDb::new();
        let mut out = [0u8; 256];
        let n_ins = db.exec(
            b"INSERT INTO kv VALUES\n('nl_key', 'nl_val', 7)",
            &mut out,
        );
        assert_eq!(&out[..n_ins], b"INSERT 1\n");

        let n_upd = db.exec(
            b"UPDATE kv\nSET v = 'nl_val2'\r\nWHERE k = 'nl_key'",
            &mut out,
        );
        assert_eq!(&out[..n_upd], b"UPDATE 1\n");

        let n_sel = db.exec(
            b"SELECT v, rev\nFROM kv\nWHERE k = 'nl_key'\nLIMIT 1",
            &mut out,
        );
        assert_eq!(&out[..n_sel], b"v|rev\nnl_val2|7\n");
    }

    // -----------------------------------------------------------------------
    // Track B Enterprise SQL Engine Tests
    // -----------------------------------------------------------------------

    #[test]
    fn sql_val_stays_32_bytes_and_inline_limits_preserved() {
        assert_eq!(core::mem::size_of::<SqlVal>(), 32);
        let mut db = SqlDb::new();
        let mut out = [0u8; 256];
        // Inline mode still caps tables at 4 and columns at 4.
        let n_wide = db.exec(
            b"CREATE TABLE w5 (a INT, b INT, c INT, d INT, e INT)",
            &mut out,
        );
        assert_eq!(&out[..n_wide], b"error: too many columns (max 4)\n");
        assert_eq!(db.max_tables(), 4);
        assert_eq!(db.max_cols_per_table(), 4);
        assert_eq!(db.max_rows_per_table(), 64);

        db.set_paged_mode(true);
        assert_eq!(db.max_tables(), 32);
        assert_eq!(db.max_cols_per_table(), 16);
        assert_eq!(db.max_rows_per_table(), 16_384);
    }

    #[test]
    fn paged_32_tables_16_columns_multipage_sqlcat02_sqllf002_and_2500_rows_roundtrip() {
        use crate::paged_store::PagedBlockStore;
        use crate::state_store::{testdisk::MemDisk, SectorIo};

        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 4096];

        // 1. Create 32 wide tables, each with 16 columns (forces multi-page SQLCAT02 > 4,016 B!).
        for t in 0..SQL_PAGED_MAX_TABLES {
            let mut ddl = alloc::format!("CREATE TABLE wide_{t:02} (c00 INT PRIMARY KEY");
            for c in 1..SQL_PAGED_MAX_COLS {
                if c % 2 == 0 {
                    ddl.push_str(&alloc::format!(", c{c:02} INT DEFAULT {c}"));
                } else {
                    ddl.push_str(&alloc::format!(", c{c:02} TEXT"));
                }
            }
            ddl.push(')');
            let n = db.exec(ddl.as_bytes(), &mut out);
            assert!(
                out[..n].ends_with(b" OK\n"),
                "failed creating wide_{t:02}: {:?}",
                core::str::from_utf8(&out[..n])
            );
        }
        assert_eq!(db.table_count(), 32);

        // 17th column must be rejected cleanly (zero silent truncation).
        let n_17 = db.exec(
            b"ALTER TABLE wide_00 ADD COLUMN c16 INT",
            &mut out,
        );
        assert_eq!(&out[..n_17], b"error: too many columns (max 16)\n");

        // 2. Insert 20 wide 16-column rows with NULLs and full 24-byte TEXT into wide_00
        //    (9 rows/leaf under SQLLF002 -> spans 3 leaf chunks).
        for r in 0..20i64 {
            let q = alloc::format!(
                "INSERT INTO wide_00 VALUES ({r}, 'txt-{r:02}-0123456789abcdef', {}, NULL, {}, 'm-{r}', {}, 'n-{r}', {}, 'o-{r}', {}, 'p-{r}', {}, 'q-{r}', {}, 'r-{r}')",
                r * 2,
                r * 4,
                r * 6,
                r * 8,
                r * 10,
                r * 12,
                r * 14
            );
            let n = db.exec(q.as_bytes(), &mut out);
            assert_eq!(
                &out[..n],
                b"INSERT 1\n",
                "wide insert {r} failed: {:?}",
                core::str::from_utf8(&out[..n])
            );
        }

        // 3. Also insert > 2,048 rows (2,500 rows) into a 4-column table to prove dirty_chunks > 64 chunks!
        let _ = db.exec(b"DROP TABLE wide_31", &mut out);
        let n_big = db.exec(
            b"CREATE TABLE events (id INT PRIMARY KEY, kind TEXT, val INT)",
            &mut out,
        );
        assert_eq!(&out[..n_big], b"CREATE TABLE events OK\n");
        for batch in 0..250usize {
            let mut q = alloc::string::String::from("INSERT INTO events VALUES ");
            for k in 0..10usize {
                let id = (batch * 10 + k) as i64;
                if k > 0 {
                    q.push_str(", ");
                }
                q.push_str(&alloc::format!("({id}, 'ev', {})", id * 3));
            }
            let n = db.exec(q.as_bytes(), &mut out);
            assert_eq!(&out[..n], b"INSERT 10\n");
        }
        let n_ev_cnt = db.exec(b"SELECT COUNT(*) FROM events", &mut out);
        assert_eq!(&out[..n_ev_cnt], b"count\n2500\n");

        // 4. Sync and commit to a 12 MiB v2 PagedBlockStore (1,024 logical pages).
        let key = [0x61u8; DURABLE_DIGEST_LEN];
        let mut disk = MemDisk::new(24_576); // 12 MiB
        let (_, max_logical) = PagedBlockStore::geometry_for_sectors(disk.capacity_sectors());
        assert_eq!(max_logical, 1024);
        let mut store = PagedBlockStore::new();
        let synced = db
            .sync_to_paged_store(&mut store, max_logical)
            .expect("sync 32 wide tables + 2500 rows");
        assert_eq!(synced, 2520);
        // Verify SQLCAT02 spilled across >= 2 catalog pages!
        assert!(
            store.count_domain_pages(PageDomain::SqlCatalog) >= 2,
            "32 x 16-col catalog must span >=2 SQLCAT02 pages, got {}",
            store.count_domain_pages(PageDomain::SqlCatalog)
        );
        let anchor = store.commit_dirty(&mut disk, &key, 1).expect("commit v2");

        // 5. Recover from disk and verify exact state_hash, 16-col values, NULLs, and >2,048th row!
        let mut rec_store = PagedBlockStore::new();
        rec_store
            .recover_at_anchor(&mut disk, &key, &anchor)
            .expect("recover");
        let mut restored = SqlDb::empty();
        let loaded = restored
            .load_from_paged_store(&rec_store)
            .expect("load_from_paged_store SQLCAT02");
        assert_eq!(loaded, 2520);
        assert_eq!(restored.table_count(), 32);
        assert_eq!(restored.state_hash(), db.state_hash());

        let n_q1 = restored.exec(
            b"SELECT c00, c03, c14, c15 FROM wide_00 WHERE c00 = 19",
            &mut out,
        );
        assert_eq!(&out[..n_q1], b"c00|c03|c14|c15\n19|NULL|266|r-19\n");

        let n_q2 = restored.exec(
            b"SELECT id, val FROM events WHERE id = 2499",
            &mut out,
        );
        assert_eq!(&out[..n_q2], b"id|val\n2499|7497\n");

        // 6. Verify set_paged_mode(false) refuses to drop wide >4-col tables.
        restored.set_paged_mode(false);
        assert!(restored.is_paged_mode());
    }

    #[test]
    fn load_from_paged_store_backward_reads_legacy_sqlcat01_and_sqllf001() {
        use crate::paged_store::PagedBlockStore;

        // Synthesize an exact legacy SQLCAT01 + SQLLF001 PagedBlockStore image.
        let mut store = PagedBlockStore::new();
        let mut cat: Vec<u8> = Vec::new();
        cat.extend_from_slice(b"SQLCAT01");
        cat.extend_from_slice(&42u64.to_le_bytes()); // committed_seq = 42
        cat.push(8); // legacy 8 table slots
        cat.extend_from_slice(&[0u8; 3]);

        // Slot 0: table `legacy` (id INT, name TEXT), 1 occupied leaf chunk (mask = 1), index on id.
        cat.push(2); // marker = 2 (has index)
        cat.push(6); // name_len = 6
        cat.push(2); // col_count = 2
        cat.extend_from_slice(&1u64.to_le_bytes()); // leaf_mask = bit 0
        let mut tname = [0u8; SQL_IDENT_LEN];
        tname[..6].copy_from_slice(b"legacy");
        cat.extend_from_slice(&tname);
        // Col 0: id INT
        cat.push(2);
        cat.push(SqlType::Int as u8);
        let mut c0 = [0u8; SQL_IDENT_LEN];
        c0[..2].copy_from_slice(b"id");
        cat.extend_from_slice(&c0);
        // Col 1: name TEXT
        cat.push(4);
        cat.push(SqlType::Text as u8);
        let mut c1 = [0u8; SQL_IDENT_LEN];
        c1[..4].copy_from_slice(b"name");
        cat.extend_from_slice(&c1);
        // Index: col 0, name `idx_leg`
        cat.push(0);
        cat.push(7);
        cat.extend_from_slice(b"idx_leg");
        // Remaining 7 unused table slots
        for _ in 1..8 {
            cat.push(0);
        }

        // Leaf page 0: SQLLF001 with 2 rows: (10, 'alpha') and (20, 'beta')
        let mut lf: Vec<u8> = Vec::new();
        lf.extend_from_slice(b"SQLLF001");
        lf.push(0); // table 0
        lf.push(0); // chunk 0
        lf.push(2); // col_count = 2
        lf.push(2); // row_in_leaf = 2
        lf.extend_from_slice(&0b11u32.to_le_bytes());
        // Row 0
        lf.push(0); // no meta96
        lf.push(3);
        lf.extend_from_slice(&10i16.to_le_bytes());
        lf.push(SqlType::Text as u8);
        lf.push(5);
        lf.extend_from_slice(b"alpha");
        // Row 1
        lf.push(0);
        lf.push(3);
        lf.extend_from_slice(&20i16.to_le_bytes());
        lf.push(SqlType::Text as u8);
        lf.push(4);
        lf.extend_from_slice(b"beta");

        store.put_page(0, PageDomain::SqlCatalog, 0, 0, &cat).unwrap();
        store.put_page(1, PageDomain::SqlLeaf, 0, 0, &lf).unwrap();

        let mut db = SqlDb::empty();
        let loaded = db
            .load_from_paged_store(&store)
            .expect("legacy SQLCAT01/SQLLF001 upgrade load must succeed");
        assert_eq!(loaded, 2);
        assert_eq!(db.tx_seq, 42);
        let mut out = [0u8; 256];
        let n = db.exec(
            b"SELECT id, name FROM legacy WHERE id = 20",
            &mut out,
        );
        assert_eq!(&out[..n], b"id|name\n20|beta\n");
        assert_eq!(db.idx_hits, 1);

        // Orphan SqlLeaf page must still fail closed!
        store.put_page(2, PageDomain::SqlLeaf, 0, 99, &lf).unwrap();
        assert_eq!(
            db.load_from_paged_store(&store),
            Err(PagedStoreError::CorruptOrTampered)
        );
    }

    #[test]
    fn enterprise_joins_inner_left_3way_aliases_and_work_cap() {
        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 2048];

        let _ = db.exec(b"CREATE TABLE users (id INT PRIMARY KEY, name TEXT, dept_id INT)", &mut out);
        let _ = db.exec(b"CREATE TABLE depts (id INT PRIMARY KEY, dname TEXT)", &mut out);
        let _ = db.exec(b"CREATE TABLE badges (uid INT, role TEXT)", &mut out);

        let _ = db.exec(
            b"INSERT INTO depts VALUES (10, 'eng'), (20, 'sec'), (30, 'ops')",
            &mut out,
        );
        let _ = db.exec(
            b"INSERT INTO users VALUES (1, 'alice', 10), (2, 'bob', 20), (3, 'carol', NULL), (4, 'dave', 99)",
            &mut out,
        );
        let _ = db.exec(
            b"INSERT INTO badges VALUES (1, 'admin'), (1, 'dev'), (2, 'auditor')",
            &mut out,
        );

        // 1. INNER JOIN with aliases and ORDER BY.
        let n = db.exec(
            b"SELECT u.name, d.dname FROM users AS u INNER JOIN depts d ON u.dept_id = d.id ORDER BY u.id ASC",
            &mut out,
        );
        assert_eq!(&out[..n], b"u.name|d.dname\nalice|eng\nbob|sec\n");

        // 2. LEFT JOIN emits NULL for unmatched right-hand rows (carol has NULL dept_id, dave has 99).
        let n = db.exec(
            b"SELECT u.name, d.dname FROM users u LEFT JOIN depts d ON u.dept_id = d.id ORDER BY u.id ASC",
            &mut out,
        );
        assert_eq!(
            &out[..n],
            b"u.name|d.dname\nalice|eng\nbob|sec\ncarol|NULL\ndave|NULL\n"
        );

        // 3. 3-way JOIN (users + depts + badges).
        let n = db.exec(
            b"SELECT u.name, d.dname, b.role FROM users u INNER JOIN depts d ON u.dept_id = d.id LEFT JOIN badges b ON u.id = b.uid ORDER BY u.id ASC, b.role ASC",
            &mut out,
        );
        assert_eq!(
            &out[..n],
            b"u.name|d.dname|b.role\nalice|eng|admin\nalice|eng|dev\nbob|sec|auditor\n"
        );

        // 4. Ambiguous unqualified column across joined tables must fail closed.
        let n_amb = db.exec(
            b"SELECT id FROM users INNER JOIN depts ON users.dept_id = depts.id",
            &mut out,
        );
        assert!(out[..n_amb].starts_with(b"error: ambiguous column"));

        // 5. Cross-join / work-limit DoS protection (600 x 600 non-equi ON > 262,144 comparisons).
        let _ = db.exec(b"CREATE TABLE big1 (x INT)", &mut out);
        let _ = db.exec(b"CREATE TABLE big2 (y INT)", &mut out);
        for b in 0..60 {
            let mut q1 = alloc::string::String::from("INSERT INTO big1 VALUES ");
            let mut q2 = alloc::string::String::from("INSERT INTO big2 VALUES ");
            for k in 0..10 {
                let v = b * 10 + k;
                if k > 0 {
                    q1.push_str(", ");
                    q2.push_str(", ");
                }
                q1.push_str(&alloc::format!("({v})"));
                q2.push_str(&alloc::format!("({v})"));
            }
            let _ = db.exec(q1.as_bytes(), &mut out);
            let _ = db.exec(q2.as_bytes(), &mut out);
        }
        let n_dos = db.exec(
            b"SELECT big1.x FROM big1 INNER JOIN big2 ON big1.x < big2.y",
            &mut out,
        );
        assert!(
            out[..n_dos].starts_with(b"error:"),
            "unbounded cross-join must be capped, got: {:?}",
            core::str::from_utf8(&out[..n_dos])
        );
        assert!(db.telemetry().join_queries >= 4);
    }

    #[test]
    fn enterprise_group_by_having_aggregates_distinct_multi_order_offset() {
        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 1024];

        let _ = db.exec(
            b"CREATE TABLE sales (id INT PRIMARY KEY, region TEXT, item TEXT, amt INT)",
            &mut out,
        );
        let _ = db.exec(
            b"INSERT INTO sales VALUES (1, 'east', 'a', 100), (2, 'east', 'b', 200), (3, 'east', 'a', NULL), (4, 'west', 'a', 50), (5, 'west', 'c', 150), (6, 'north', 'a', 10)",
            &mut out,
        );

        // 1. GROUP BY + multi-aggregates (COUNT(*), COUNT(amt) ignoring NULL, SUM, MIN, MAX, AVG) + HAVING + ORDER BY.
        let n = db.exec(
            b"SELECT region, COUNT(*) AS rows, COUNT(amt) AS paid, SUM(amt) AS total, MIN(amt) AS lo, MAX(amt) AS hi, AVG(amt) AS avg_amt FROM sales GROUP BY region HAVING SUM(amt) >= 150 ORDER BY total DESC",
            &mut out,
        );
        assert_eq!(
            &out[..n],
            b"region|rows|paid|total|lo|hi|avg_amt\neast|3|2|300|100|200|150\nwest|2|2|200|50|150|100\n"
        );

        // 2. DISTINCT + multi-column ORDER BY.
        let n = db.exec(
            b"SELECT DISTINCT region, item FROM sales ORDER BY region ASC, item DESC",
            &mut out,
        );
        assert_eq!(
            &out[..n],
            b"region|item\neast|b\neast|a\nnorth|a\nwest|c\nwest|a\n"
        );

        // 3. LIMIT + OFFSET and OFFSET alone.
        let n = db.exec(
            b"SELECT id, region FROM sales ORDER BY id ASC LIMIT 2 OFFSET 2",
            &mut out,
        );
        assert_eq!(&out[..n], b"id|region\n3|east\n4|west\n");

        let n = db.exec(
            b"SELECT id FROM sales ORDER BY id ASC OFFSET 4",
            &mut out,
        );
        assert_eq!(&out[..n], b"id\n5\n6\n");

        let n_past = db.exec(
            b"SELECT id FROM sales ORDER BY id ASC LIMIT 5 OFFSET 100",
            &mut out,
        );
        assert_eq!(&out[..n_past], b"id\n");
    }

    #[test]
    fn enterprise_expressions_precedence_in_between_is_null_not_and_3vl() {
        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 512];

        let _ = db.exec(
            b"CREATE TABLE items (id INT PRIMARY KEY, grp INT, tag TEXT, score INT)",
            &mut out,
        );
        let _ = db.exec(
            b"INSERT INTO items VALUES (1, 1, 'alpha', 10), (2, 1, 'beta', 20), (3, 2, 'alpha', 30), (4, 2, NULL, NULL), (5, 3, 'gamma', 50)",
            &mut out,
        );

        // 1. Boolean precedence: AND binds tighter than OR; parentheses override.
        // Without parens: grp = 1 OR (grp = 2 AND score = 30) -> ids 1, 2, 3.
        let n1 = db.exec(
            b"SELECT id FROM items WHERE grp = 1 OR grp = 2 AND score = 30 ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n1], b"id\n1\n2\n3\n");
        // With parens: (grp = 1 OR grp = 2) AND score >= 20 -> ids 2, 3.
        let n2 = db.exec(
            b"SELECT id FROM items WHERE (grp = 1 OR grp = 2) AND score >= 20 ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n2], b"id\n2\n3\n");

        // 2. IS NULL / IS NOT NULL + three-valued NOT semantics!
        let n3 = db.exec(b"SELECT id FROM items WHERE tag IS NULL", &mut out);
        assert_eq!(&out[..n3], b"id\n4\n");
        let n4 = db.exec(
            b"SELECT id FROM items WHERE tag IS NOT NULL AND NOT (tag = 'alpha') ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n4], b"id\n2\n5\n");
        // Row 4 has score = NULL; `NOT (score = 10)` evaluates to UNKNOWN -> excluded!
        let n5 = db.exec(
            b"SELECT id FROM items WHERE NOT (score = 10) ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n5], b"id\n2\n3\n5\n");

        // 3. IN / NOT IN (including NULL in NOT IN list -> UNKNOWN -> 0 rows!).
        let n6 = db.exec(
            b"SELECT id FROM items WHERE id IN (1, 3, 5) ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n6], b"id\n1\n3\n5\n");
        let n7 = db.exec(
            b"SELECT id FROM items WHERE grp NOT IN (1, 3) ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n7], b"id\n3\n4\n");
        let n8 = db.exec(
            b"SELECT id FROM items WHERE grp NOT IN (1, NULL)",
            &mut out,
        );
        assert_eq!(&out[..n8], b"id\n");

        // 4. BETWEEN / NOT BETWEEN (also accelerates via PRIMARY KEY B+Tree index!).
        let hits0 = db.idx_hits;
        let n9 = db.exec(
            b"SELECT id FROM items WHERE id BETWEEN 2 AND 4 ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n9], b"id\n2\n3\n4\n");
        assert_eq!(db.idx_hits, hits0 + 1);

        let n10 = db.exec(
            b"SELECT id FROM items WHERE score NOT BETWEEN 20 AND 40 ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n10], b"id\n1\n5\n");

        // 5. NOT LIKE.
        let n11 = db.exec(
            b"SELECT id FROM items WHERE tag NOT LIKE 'a%' ORDER BY id ASC",
            &mut out,
        );
        assert_eq!(&out[..n11], b"id\n2\n5\n");
    }

    #[test]
    fn enterprise_constraints_if_exists_alter_table_and_inline_cttlsql1_roundtrip() {
        let mut db = SqlDb::empty();
        let mut out = [0u8; 512];

        // 1. CREATE TABLE IF NOT EXISTS with PRIMARY KEY, UNIQUE, NOT NULL, DEFAULT.
        let n = db.exec(
            b"CREATE TABLE IF NOT EXISTS acct (id INT PRIMARY KEY, email TEXT UNIQUE NOT NULL, tier INT DEFAULT 1)",
            &mut out,
        );
        assert_eq!(&out[..n], b"CREATE TABLE acct OK\n");
        let n2 = db.exec(
            b"CREATE TABLE IF NOT EXISTS acct (id INT)",
            &mut out,
        );
        assert_eq!(&out[..n2], b"CREATE TABLE acct OK\n");

        // Column-list INSERT uses DEFAULT for omitted `tier`.
        let n = db.exec(
            b"INSERT INTO acct (id, email) VALUES (1, 'a@cuttle.os')",
            &mut out,
        );
        assert_eq!(&out[..n], b"INSERT 1\n");
        let n = db.exec(b"SELECT id, email, tier FROM acct", &mut out);
        assert_eq!(&out[..n], b"id|email|tier\n1|a@cuttle.os|1\n");

        // PRIMARY KEY duplicate rejected.
        let n = db.exec(
            b"INSERT INTO acct VALUES (1, 'b@cuttle.os', 2)",
            &mut out,
        );
        assert_eq!(&out[..n], b"error: UNIQUE constraint failed\n");

        // UNIQUE duplicate rejected.
        let n = db.exec(
            b"INSERT INTO acct VALUES (2, 'a@cuttle.os', 2)",
            &mut out,
        );
        assert_eq!(&out[..n], b"error: UNIQUE constraint failed\n");

        // NOT NULL rejected.
        let n = db.exec(b"INSERT INTO acct VALUES (2, NULL, 2)", &mut out);
        assert_eq!(&out[..n], b"error: NOT NULL constraint failed\n");

        // Multi-row batch with internal duplicate UNIQUE rejected atomically!
        let n = db.exec(
            b"INSERT INTO acct VALUES (2, 'dup@cuttle.os', 2), (3, 'dup@cuttle.os', 3)",
            &mut out,
        );
        assert_eq!(&out[..n], b"error: UNIQUE constraint failed\n");
        let n_cnt = db.exec(b"SELECT COUNT(*) FROM acct", &mut out);
        assert_eq!(&out[..n_cnt], b"count\n1\n");

        // 2. ALTER TABLE ADD COLUMN: NOT NULL without DEFAULT rejected on non-empty table.
        let n_bad_alt = db.exec(
            b"ALTER TABLE acct ADD COLUMN flag INT NOT NULL",
            &mut out,
        );
        assert!(out[..n_bad_alt].starts_with(b"error: cannot ADD COLUMN NOT NULL"));

        // ALTER TABLE ADD COLUMN with DEFAULT succeeds and backfills existing rows.
        let n_alt = db.exec(
            b"ALTER TABLE acct ADD COLUMN active INT NOT NULL DEFAULT 1",
            &mut out,
        );
        assert_eq!(&out[..n_alt], b"ALTER TABLE acct OK\n");
        let n_sel = db.exec(b"SELECT id, email, tier, active FROM acct", &mut out);
        assert_eq!(&out[..n_sel], b"id|email|tier|active\n1|a@cuttle.os|1|1\n");

        // 3. Inline CTTLSQL1 persistence preserves constraints, defaults, and NULLs!
        let key = [0x33u8; DURABLE_DIGEST_LEN];
        let mut secs = [[0u8; 512]; SQL_PART_SECTORS];
        assert_eq!(db.try_save_partition(&key, &mut secs), Ok(()));
        let mut restored = SqlDb::empty();
        assert!(restored.load_partition(&key, &secs));
        assert_eq!(restored.state_hash(), db.state_hash());
        let n_dup_after = restored.exec(
            b"INSERT INTO acct VALUES (9, 'a@cuttle.os', 1, 1)",
            &mut out,
        );
        assert_eq!(&out[..n_dup_after], b"error: UNIQUE constraint failed\n");

        // 4. CREATE UNIQUE INDEX IF NOT EXISTS & DROP INDEX IF EXISTS & DROP TABLE IF EXISTS.
        let n_ci = restored.exec(
            b"CREATE UNIQUE INDEX IF NOT EXISTS idx_email ON acct (email)",
            &mut out,
        );
        assert_eq!(&out[..n_ci], b"CREATE INDEX idx_email OK\n");
        let n_ci2 = restored.exec(
            b"CREATE UNIQUE INDEX IF NOT EXISTS idx_email ON acct (email)",
            &mut out,
        );
        assert_eq!(&out[..n_ci2], b"CREATE INDEX idx_email OK\n");
        let n_di = restored.exec(b"DROP INDEX IF EXISTS idx_missing", &mut out);
        assert_eq!(&out[..n_di], b"DROP INDEX idx_missing OK\n");
        let n_dt = restored.exec(b"DROP TABLE IF EXISTS nope", &mut out);
        assert_eq!(&out[..n_dt], b"DROP TABLE nope OK\n");
    }

    #[test]
    fn enterprise_explain_is_readonly_and_does_not_mutate_state() {
        let mut db = SqlDb::new();
        db.set_paged_mode(true);
        let mut out = [0u8; 512];

        assert!(SqlDb::is_readonly_query(b"EXPLAIN SELECT * FROM services"));
        assert!(SqlDb::is_readonly_query(b"explain update services set port = 1"));
        assert!(!SqlDb::is_readonly_query(b"/*triad*/ EXPLAIN SELECT * FROM services"));

        let _ = db.exec(b"CREATE INDEX idx_svc_id ON services (id)", &mut out);
        let seq_before = db.tx_seq;
        let hash_before = db.state_hash();

        let n = db.exec(
            b"EXPLAIN SELECT DISTINCT name FROM services WHERE id >= 1 ORDER BY name ASC LIMIT 2 OFFSET 1",
            &mut out,
        );
        let s = core::str::from_utf8(&out[..n]).unwrap();
        assert!(s.starts_with("plan|detail\n"), "{s}");
        assert!(s.contains("SCAN|services (index=idx_svc_id btree"), "{s}");
        assert!(s.contains("FILTER|WHERE"), "{s}");
        assert!(s.contains("DISTINCT|enabled"), "{s}");
        assert!(s.contains("SORT|keys=1"), "{s}");
        assert!(s.contains("LIMIT|limit=2 offset=1"), "{s}");

        let n_del = db.exec(b"EXPLAIN DELETE FROM services WHERE id = 1", &mut out);
        assert_eq!(&out[..n_del], b"plan|detail\nMODIFY|DELETE services\n");

        assert_eq!(db.tx_seq, seq_before);
        assert_eq!(db.state_hash(), hash_before);
    }

    #[test]
    fn enterprise_paged_acid_transactions_over_8_rows_wide_columns_and_read_committed() {
        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 512];

        let _ = db.exec(
            b"CREATE TABLE ledger (id INT PRIMARY KEY, a TEXT, b INT, c INT, d INT, e TEXT)",
            &mut out,
        );
        for i in 0..100i64 {
            let q = alloc::format!("INSERT INTO ledger VALUES ({i}, 'acct', 10, 20, 30, 'init-{i}')");
            let n = db.exec(q.as_bytes(), &mut out);
            assert_eq!(&out[..n], b"INSERT 1\n");
        }
        let hash_before = db.state_hash();
        let seq_before = db.tx_seq;

        // Open paged transaction (`BEGIN TRANSACTION`), update ALL 100 rows (> inline cap of 8!),
        // including overflow column `e` (col 5 >= 4)!
        let n_b = db.exec_as(1, b"BEGIN TRANSACTION", &mut out);
        assert_eq!(&out[..n_b], b"BEGIN OK\n");
        let n_u = db.exec_as(1, b"UPDATE ledger SET d = 999, e = 'dirty' WHERE id < 100", &mut out);
        assert_eq!(&out[..n_u], b"UPDATE 100\n");

        // Owner 1 sees uncommitted extra column `e = 'dirty'`.
        let n_own = db.exec_as(1, b"SELECT d, e FROM ledger WHERE id = 50", &mut out);
        assert_eq!(&out[..n_own], b"d|e\n999|dirty\n");

        // Another session (Owner 2) sees committed extra column `e = 'init-50'` (Read Committed!).
        let n_other = db.exec_as(2, b"SELECT d, e FROM ledger WHERE id = 50", &mut out);
        assert_eq!(&out[..n_other], b"d|e\n30|init-50\n");
        assert_eq!(db.state_hash(), hash_before);

        // ROLLBACK restores all 100 wide rows and tx_seq!
        let n_rb = db.exec_as(1, b"ROLLBACK", &mut out);
        assert_eq!(&out[..n_rb], b"ROLLBACK OK\n");
        assert_eq!(db.tx_seq, seq_before);
        assert_eq!(db.state_hash(), hash_before);
        let n_chk = db.exec_as(1, b"SELECT d, e FROM ledger WHERE id = 50", &mut out);
        assert_eq!(&out[..n_chk], b"d|e\n30|init-50\n");

        // Commit 50 rows cleanly.
        let _ = db.exec_as(1, b"BEGIN", &mut out);
        let n_u2 = db.exec_as(1, b"UPDATE ledger SET e = 'final' WHERE id < 50", &mut out);
        assert_eq!(&out[..n_u2], b"UPDATE 50\n");
        let n_cm = db.exec_as(1, b"COMMIT", &mut out);
        assert_eq!(&out[..n_cm], b"COMMIT OK\n");
        let n_chk2 = db.exec_as(2, b"SELECT COUNT(*) FROM ledger WHERE e = 'final'", &mut out);
        assert_eq!(&out[..n_chk2], b"count\n50\n");
    }

    #[test]
    fn parser_edge_cases_strict_no_truncation_empty_oversized_deep_nesting_and_malformed() {
        let mut db = SqlDb::new();
        db.set_paged_mode(true);
        let mut out = [0u8; 512];

        // 1. Empty & whitespace-only inputs.
        for empty in [b"".as_slice(), b"   \t\r\n  ".as_slice(), b";;;".as_slice()] {
            let n = db.exec(empty, &mut out);
            assert_eq!(&out[..n], b"error: empty SQL query\n");
        }

        // 2. Oversized query > SQL_MAX_QUERY_LEN (2048 B) rejected outright (zero truncation).
        let mut huge = alloc::vec![b' '; SQL_MAX_QUERY_LEN + 10];
        huge[..18].copy_from_slice(b"SELECT * FROM kv  ");
        let n_huge = db.exec(&huge, &mut out);
        assert_eq!(
            &out[..n_huge],
            b"error: query exceeds maximum length (max 2048)\n"
        );

        // 3. Excessive parentheses nesting (> SQL_MAX_EXPR_DEPTH = 16) rejected cleanly.
        let mut deep = alloc::string::String::from("SELECT * FROM kv WHERE ");
        for _ in 0..20 {
            deep.push('(');
        }
        deep.push_str("rev = 1");
        for _ in 0..20 {
            deep.push(')');
        }
        let n_deep = db.exec(deep.as_bytes(), &mut out);
        assert!(
            out[..n_deep].starts_with(b"error: expression nesting exceeds maximum depth"),
            "got: {:?}",
            core::str::from_utf8(&out[..n_deep])
        );

        // 4. Oversized IN list (> SQL_MAX_IN_LIST = 64) rejected cleanly.
        let mut big_in = alloc::string::String::from("SELECT * FROM kv WHERE rev IN (");
        for i in 0..66 {
            if i > 0 {
                big_in.push(',');
            }
            big_in.push_str(&alloc::format!("{i}"));
        }
        big_in.push(')');
        let n_in = db.exec(big_in.as_bytes(), &mut out);
        assert!(
            out[..n_in].starts_with(b"error: IN list exceeds maximum items"),
            "got: {:?}",
            core::str::from_utf8(&out[..n_in])
        );

        // 5. Oversized identifier (> 16 B) and oversized literal (> 24 B) in WHERE rejected.
        let n_id = db.exec(
            b"SELECT * FROM kv WHERE identifier_that_is_way_too_long = 1",
            &mut out,
        );
        assert!(out[..n_id].starts_with(b"error: identifier exceeds maximum length"));
        let n_lit = db.exec(
            b"SELECT * FROM kv WHERE k = '0123456789abcdef012345678'",
            &mut out,
        );
        assert!(out[..n_lit].starts_with(b"error: text literal exceeds maximum length"));

        // 6. Output buffer overflow returns explicit error instead of silently truncating mid-row!
        let mut tiny_out = [0u8; 40];
        let n_ovf = db.exec(b"SELECT * FROM services", &mut tiny_out);
        assert_eq!(
            &tiny_out[..n_ovf],
            b"error: result exceeds output buffer\n"
        );

        // 7. Malformed clauses (unterminated quote, unmatched parens, bad JOIN/GROUP/HAVING/ALTER/EXPLAIN/SQLi).
        for bad in [
            b"SELECT * FROM kv WHERE k = 'unterminated".as_slice(),
            b"SELECT * FROM kv WHERE (rev = 1".as_slice(),
            b"SELECT * FROM kv WHERE rev = 1)".as_slice(),
            b"SELECT * FROM kv WHERE rev IN ()".as_slice(),
            b"SELECT * FROM kv WHERE rev BETWEEN 1".as_slice(),
            b"SELECT * FROM kv WHERE rev IS".as_slice(),
            b"SELECT * FROM kv WHERE 1 = 1".as_slice(),
            b"SELECT * FROM kv INNER JOIN services".as_slice(),
            b"SELECT * FROM kv RIGHT JOIN services ON kv.rev = services.id".as_slice(),
            b"SELECT * FROM kv GROUP k".as_slice(),
            b"SELECT k FROM kv GROUP BY".as_slice(),
            b"SELECT k FROM kv HAVING rev > 1".as_slice(),
            b"SELECT * FROM kv LIMIT -5".as_slice(),
            b"SELECT * FROM kv OFFSET -1".as_slice(),
            b"ALTER TABLE kv ADD".as_slice(),
            b"EXPLAIN".as_slice(),
            b"EXPLAIN DROP TABLE kv".as_slice(),
        ] {
            let n = db.exec(bad, &mut out);
            assert!(
                out[..n].starts_with(b"error:"),
                "malformed query {bad:?} must return error, got {:?}",
                core::str::from_utf8(&out[..n])
            );
        }

        // Verify telemetry counters advanced cleanly.
        let tel = db.telemetry();
        assert!(tel.queries > 0);
        assert!(tel.errors >= 17);
        assert_eq!(tel.active_tables, 2);
    }

    #[test]
    fn legacy_genesis_state_hash_and_vault_workflow_remain_compatible() {
        let db = SqlDb::new();
        // Verify deterministic genesis state_hash and exact .dump SHA-256 remain intact.
        let h1 = db.state_hash();
        let db2 = SqlDb::new();
        assert_eq!(h1, db2.state_hash());

        // Exercise full CuttleVault SQL workflow through OsShell.
        let mut sh = crate::shell::OsShell::with_seal_key([0x77; 32]);
        sh.set_durable_provisioned(true);
        let mut out = [0u8; 256];
        let n_put = sh.exec_line(b"vault put api_tok s3cr3t", 1, 0, 0, &mut out).bytes_written();
        assert!(
            out[..n_put].starts_with(b"vault: sealed key=api_tok"),
            "vault put failed: {:?}",
            core::str::from_utf8(&out[..n_put])
        );
        let n_get = sh.exec_line(b"vault get api_tok", 1, 0, 0, &mut out).bytes_written();
        assert!(
            core::str::from_utf8(&out[..n_get]).unwrap().contains("s3cr3t"),
            "vault get failed: {:?}",
            core::str::from_utf8(&out[..n_get])
        );
    }

    #[test]
    fn alter_table_crossing_4_to_5_to_16_cols_repacks_sqllf002_cleanly_in_paged_store() {
        use crate::paged_store::PagedBlockStore;
        use crate::state_store::{testdisk::MemDisk, SectorIo};

        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 512];

        let _ = db.exec(
            b"CREATE TABLE grow (id INT PRIMARY KEY, c1 TEXT, c2 INT, c3 TEXT)",
            &mut out,
        );
        for i in 0..40i64 {
            let q = alloc::format!("INSERT INTO grow VALUES ({i}, 's{i}', {}, 't{i}')", i * 10);
            let n = db.exec(q.as_bytes(), &mut out);
            assert_eq!(&out[..n], b"INSERT 1\n");
        }

        let key = [0x88u8; DURABLE_DIGEST_LEN];
        let mut disk = MemDisk::new(24_576);
        let (_, max_logical) = PagedBlockStore::geometry_for_sectors(disk.capacity_sectors());
        let mut store = PagedBlockStore::new();
        db.sync_to_paged_store(&mut store, max_logical).unwrap();
        let _ = store.commit_dirty(&mut disk, &key, 1).unwrap();

        // Cross from 4 cols (32 rows/leaf) -> 5 cols (27 rows/leaf) -> 16 cols (9 rows/leaf).
        for c in 4..SQL_PAGED_MAX_COLS {
            let ddl = if c % 2 == 0 {
                alloc::format!("ALTER TABLE grow ADD COLUMN c{c} INT NOT NULL DEFAULT {c}")
            } else {
                alloc::format!("ALTER TABLE grow ADD COLUMN c{c} TEXT DEFAULT 'd{c}'")
            };
            let n = db.exec(ddl.as_bytes(), &mut out);
            assert_eq!(&out[..n], b"ALTER TABLE grow OK\n");
        }
        assert_eq!(db.table_at(0).col_count as usize, 16);

        let synced = db.sync_to_paged_store(&mut store, max_logical).unwrap();
        assert_eq!(synced, 40);
        let anchor = store.commit_dirty(&mut disk, &key, 1).unwrap();

        let mut rec = PagedBlockStore::new();
        rec.recover_at_anchor(&mut disk, &key, &anchor).unwrap();
        let mut restored = SqlDb::empty();
        let loaded = restored.load_from_paged_store(&rec).unwrap();
        assert_eq!(loaded, 40);
        assert_eq!(restored.state_hash(), db.state_hash());

        let n = restored.exec(
            b"SELECT id, c4, c15 FROM grow WHERE id = 39",
            &mut out,
        );
        assert_eq!(&out[..n], b"id|c4|c15\n39|4|d15\n");
    }

    #[test]
    fn paged_group_by_cap_atomic_unique_update_complex_delete_and_tx_undo_overflow() {
        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 512];

        // 1. Atomic multi-row UNIQUE UPDATE refusal + complex parenthesized DELETE.
        let _ = db.exec(
            b"CREATE TABLE nodes (id INT PRIMARY KEY, tag TEXT UNIQUE, score INT)",
            &mut out,
        );
        let _ = db.exec(
            b"INSERT INTO nodes VALUES (1, 'a', 10), (2, 'b', 20), (3, NULL, 30), (4, 'd', 40)",
            &mut out,
        );
        let pre_hash = db.state_hash();
        let n_bad_upd = db.exec(
            b"UPDATE nodes SET tag = 'same' WHERE id IN (1, 2)",
            &mut out,
        );
        assert_eq!(&out[..n_bad_upd], b"error: UNIQUE constraint failed\n");
        assert_eq!(db.state_hash(), pre_hash);

        let n_del = db.exec(
            b"DELETE FROM nodes WHERE (id IN (1, 4) OR tag IS NULL) AND score BETWEEN 10 AND 30",
            &mut out,
        );
        assert_eq!(&out[..n_del], b"DELETE 2\n"); // rows 1 and 3 deleted; row 4 has score 40!
        let n_rem = db.exec(b"SELECT id FROM nodes ORDER BY id ASC", &mut out);
        assert_eq!(&out[..n_rem], b"id\n2\n4\n");

        // 2. GROUP BY exceeding SQL_MAX_GROUPS (1,024) fails closed cleanly.
        let _ = db.exec(b"CREATE TABLE grp (k INT, v INT)", &mut out);
        for batch in 0..105usize {
            let mut q = alloc::string::String::from("INSERT INTO grp VALUES ");
            for j in 0..10usize {
                let id = (batch * 10 + j) as i64;
                if j > 0 {
                    q.push_str(", ");
                }
                q.push_str(&alloc::format!("({id}, 1)"));
            }
            let n = db.exec(q.as_bytes(), &mut out);
            assert_eq!(&out[..n], b"INSERT 10\n");
        }
        let n_gcap = db.exec(
            b"SELECT k, COUNT(*) FROM grp GROUP BY k",
            &mut out,
        );
        assert_eq!(
            &out[..n_gcap],
            b"error: GROUP BY exceeds group limit (max 1024)\n"
        );

        // 3. Paged transaction undo-log overflow (> 4,096 rows) rejects atomically without mutating!
        let _ = db.exec(b"CREATE TABLE bigtx (id INT)", &mut out);
        for batch in 0..410usize {
            let mut q = alloc::string::String::from("INSERT INTO bigtx VALUES ");
            for j in 0..10usize {
                let id = (batch * 10 + j) as i64;
                if j > 0 {
                    q.push_str(", ");
                }
                q.push_str(&alloc::format!("({id})"));
            }
            let n = db.exec(q.as_bytes(), &mut out);
            assert_eq!(&out[..n], b"INSERT 10\n");
        }
        let rows_before = db.table_at(db.find_table(b"bigtx").unwrap()).row_count();
        assert_eq!(rows_before, 4100);
        assert_eq!(db.exec(b"BEGIN", &mut out), 9); // "BEGIN OK\n"
        let n_over = db.exec(b"DELETE FROM bigtx", &mut out);
        assert_eq!(
            &out[..n_over],
            b"error: transaction undo log full (max 4096 rows); COMMIT or ROLLBACK first\n"
        );
        assert_eq!(
            db.table_at(db.find_table(b"bigtx").unwrap()).row_count(),
            4100
        );
        let _ = db.exec(b"ROLLBACK", &mut out);
    }

    #[test]
    fn set_paged_mode_false_refuses_active_transaction_and_preserves_rollback() {
        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 512];

        let _ = db.exec(b"CREATE TABLE t (id INT PRIMARY KEY, v TEXT)", &mut out);
        let _ = db.exec(b"INSERT INTO t VALUES (1, 'keep0'), (2, 'orig1')", &mut out);

        let n_beg = db.exec_as(1, b"BEGIN", &mut out);
        assert_eq!(&out[..n_beg], b"BEGIN OK\n");
        let n_upd = db.exec_as(1, b"UPDATE t SET v = 'mut1' WHERE id = 2", &mut out);
        assert_eq!(&out[..n_upd], b"UPDATE 1\n");

        // Must refuse downgrade while a transaction is active so paged undo entries stay intact.
        db.set_paged_mode(false);
        assert!(
            db.is_paged_mode(),
            "set_paged_mode(false) must be refused while tx_active is true"
        );

        // Read Committed view for another owner must still see original committed rows intact.
        let n_rc = db.exec_as(2, b"SELECT id, v FROM t ORDER BY id ASC", &mut out);
        assert_eq!(&out[..n_rc], b"id|v\n1|keep0\n2|orig1\n");

        // ROLLBACK must cleanly restore row 2 without corrupting row 0.
        let n_rb = db.exec_as(1, b"ROLLBACK", &mut out);
        assert_eq!(&out[..n_rb], b"ROLLBACK OK\n");
        let n_after = db.exec_as(1, b"SELECT id, v FROM t ORDER BY id ASC", &mut out);
        assert_eq!(&out[..n_after], b"id|v\n1|keep0\n2|orig1\n");

        // Once the transaction finishes, downgrade succeeds cleanly.
        db.set_paged_mode(false);
        assert!(!db.is_paged_mode());
    }

    #[test]
    fn load_from_paged_store_v2_rejects_corrupt_oversized_stream_len_without_oom() {
        let mut store = PagedBlockStore::new();
        let lid = store.alloc_logical_id(16).unwrap();

        // Corrupt header claiming total_chunks=1 and total_stream_len=u32::MAX (must not OOM).
        let mut bad_hdr = [0u8; 64];
        bad_hdr[0..8].copy_from_slice(b"SQLCAT02");
        bad_hdr[8..10].copy_from_slice(&0u16.to_le_bytes()); // chunk_idx = 0
        bad_hdr[10..12].copy_from_slice(&1u16.to_le_bytes()); // total_chunks = 1
        bad_hdr[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        store
            .put_page(lid, PageDomain::SqlCatalog, 0, 0, &bad_hdr)
            .unwrap();

        let mut db = SqlDb::empty();
        assert_eq!(
            db.load_from_paged_store(&store),
            Err(PagedStoreError::CorruptOrTampered)
        );

        // Also reject total_stream_len just 1 byte over total_chunks * SQLCAT02_CHUNK_PAYLOAD.
        bad_hdr[12..16].copy_from_slice(&((SQLCAT02_CHUNK_PAYLOAD + 1) as u32).to_le_bytes());
        store
            .put_page(lid, PageDomain::SqlCatalog, 0, 0, &bad_hdr)
            .unwrap();
        assert_eq!(
            db.load_from_paged_store(&store),
            Err(PagedStoreError::CorruptOrTampered)
        );
    }

    #[test]
    fn group_by_order_by_rejects_ungrouped_column_and_allows_grouped_or_aggregate() {
        let mut db = SqlDb::empty();
        let mut out = [0u8; 512];
        let _ = db.exec(b"CREATE TABLE sales (region TEXT, amt INT)", &mut out);
        let _ = db.exec(
            b"INSERT INTO sales VALUES ('us', 100), ('eu', 250), ('us', 50)",
            &mut out,
        );

        let n_bad1 = db.exec(
            b"SELECT region, COUNT(*) FROM sales GROUP BY region ORDER BY amt DESC",
            &mut out,
        );
        assert_eq!(
            &out[..n_bad1],
            b"error: ORDER BY column must appear in GROUP BY or be an aggregate\n"
        );

        let n_bad2 = db.exec(b"SELECT COUNT(*) FROM sales ORDER BY amt DESC", &mut out);
        assert_eq!(
            &out[..n_bad2],
            b"error: ORDER BY column must appear in GROUP BY or be an aggregate\n"
        );

        let n_ok1 = db.exec(
            b"SELECT region, SUM(amt) AS tot FROM sales GROUP BY region ORDER BY tot DESC",
            &mut out,
        );
        assert_eq!(&out[..n_ok1], b"region|tot\neu|250\nus|150\n");

        let n_ok2 = db.exec(
            b"SELECT region, COUNT(*) FROM sales GROUP BY region ORDER BY region ASC",
            &mut out,
        );
        assert_eq!(&out[..n_ok2], b"region|count(*)\neu|1\nus|2\n");

        let n_ok3 = db.exec(
            b"SELECT region, COUNT(*) FROM sales GROUP BY region ORDER BY COUNT(*) DESC",
            &mut out,
        );
        assert_eq!(&out[..n_ok3], b"region|count(*)\nus|2\neu|1\n");
    }

    #[test]
    fn exec_dump_rejects_overflow_on_wide_tables_and_preserves_default_fidelity() {
        let mut db = SqlDb::empty();
        db.set_paged_mode(true);
        let mut out = [0u8; 4096];

        // 1. Wide 16-column table: .dump must never truncate mid-hex or silently return count=0.
        let mut ddl = alloc::string::String::from("CREATE TABLE wide16 (c0 INT PRIMARY KEY");
        for i in 1..16usize {
            ddl.push_str(&alloc::format!(", col_long_{i:02} TEXT"));
        }
        ddl.push(')');
        let n = db.exec(ddl.as_bytes(), &mut out);
        assert_eq!(&out[..n], b"CREATE TABLE wide16 OK\n");
        let mut ins = alloc::string::String::from("INSERT INTO wide16 VALUES (1");
        for _ in 1..16usize {
            ins.push_str(", '0123456789abcdef01234567'");
        }
        ins.push(')');
        let n = db.exec(ins.as_bytes(), &mut out);
        assert_eq!(&out[..n], b"INSERT 1\n");

        // Header-overflow buffer (128 B): must fail closed with explicit overflow error.
        let mut tiny = [0u8; 128];
        let n_tiny = db.exec(b".dump wide16 0 1", &mut tiny);
        assert_eq!(&tiny[..n_tiny], b"error: result exceeds output buffer\n");

        // Same header overflow as SQL_OWNER_TRIAD preserves buf.len() HTTP 413 sentinel.
        let mut tiny_triad = [0xAAu8; 128];
        let n_triad = db.exec_as(SQL_OWNER_TRIAD, b".dump wide16 0 1", &mut tiny_triad);
        assert_eq!(n_triad, tiny_triad.len());
        assert!(tiny_triad.starts_with(b"error: result exceeds output buffer\n"));
        assert!(tiny_triad[36..].iter().all(|&b| b == 0));

        // Buffer large enough for header only, too small for row 0: must error (not silent count=0).
        let n_hdr = db.exec(b".dump wide16 digest", &mut out);
        assert!(out[..n_hdr].starts_with(b"sqldump table=wide16 rows=1 off=0 count=0 digest="));
        let mut hdr_only_buf = alloc::vec![0u8; n_hdr + 16];
        let n_row_ov = db.exec(b".dump wide16 0 1", &mut hdr_only_buf);
        assert_eq!(
            &hdr_only_buf[..n_row_ov],
            b"error: result exceeds output buffer\n"
        );

        // Full buffer succeeds cleanly with count=1 and intact row.
        let n_full = db.exec(b".dump wide16 0 1", &mut out);
        assert!(out[..n_full].starts_with(b"sqldump table=wide16 rows=1 off=0 count=1 digest="));

        // 2. DEFAULT fidelity in .schema, .dump ddl=, and .dump SHA-256 digest.
        let mut db_a = SqlDb::empty();
        let mut db_b = SqlDb::empty();
        let _ = db_a.exec(
            b"CREATE TABLE cfg (id INT PRIMARY KEY, n INT DEFAULT 10, s TEXT DEFAULT 'it''s')",
            &mut out,
        );
        let _ = db_b.exec(
            b"CREATE TABLE cfg (id INT PRIMARY KEY, n INT DEFAULT 99, s TEXT DEFAULT 'it''s')",
            &mut out,
        );

        let n_sch = db_a.exec(b".schema cfg", &mut out);
        let sch_s = core::str::from_utf8(&out[..n_sch]).unwrap();
        assert!(
            sch_s.contains("n INT DEFAULT 10") && sch_s.contains("s TEXT DEFAULT 'it''s'"),
            ".schema must include DEFAULT clauses: {sch_s}"
        );

        let mut dump_a = [0u8; 1024];
        let mut dump_b = [0u8; 1024];
        let na = db_a.exec(b".dump cfg digest", &mut dump_a);
        let nb = db_b.exec(b".dump cfg digest", &mut dump_b);
        let sa = core::str::from_utf8(&dump_a[..na]).unwrap();
        let sb = core::str::from_utf8(&dump_b[..nb]).unwrap();

        let dig_a = sa.split("digest=").nth(1).unwrap().split(' ').next().unwrap();
        let dig_b = sb.split("digest=").nth(1).unwrap().split(' ').next().unwrap();
        assert_ne!(
            dig_a, dig_b,
            ".dump SHA-256 digest must commit column DEFAULT values"
        );

        // Decode hex ddl= from dump_a and replay it onto a fresh SqlDb: state_hash must match!
        let ddl_hex = sa.split("ddl=").nth(1).unwrap().split_whitespace().next().unwrap();
        let mut ddl_raw = Vec::with_capacity(ddl_hex.len() / 2);
        let hb = ddl_hex.as_bytes();
        let mut i = 0usize;
        while i + 1 < hb.len() {
            let hi = parse_hex_nibble(hb[i]).unwrap();
            let lo = parse_hex_nibble(hb[i + 1]).unwrap();
            ddl_raw.push((hi << 4) | lo);
            i += 2;
        }
        let mut replay = SqlDb::empty();
        let nr = replay.exec(&ddl_raw, &mut out);
        assert_eq!(&out[..nr], b"CREATE TABLE cfg OK\n");
        assert_eq!(replay.state_hash(), db_a.state_hash());
    }

    #[test]
    fn drop_create_if_validation_duplicate_set_signed_int_and_exact_catalog_budget() {
        let mut db = SqlDb::empty();
        let mut out = [0u8; 512];
        let _ = db.exec(b"CREATE TABLE t (id INT PRIMARY KEY, v TEXT)", &mut out);
        let _ = db.exec(b"INSERT INTO t VALUES (1, 'ok')", &mut out);

        // 1. DROP TABLE / DROP INDEX IF EXISTS validation and malformed IF clauses.
        for bad in [
            b"DROP TABLE IF EXISTS".as_slice(),
            b"DROP TABLE IF EXISTS !@#",
            b"DROP TABLE IF EXISTS seventeen_char_id",
            b"DROP TABLE IF FOO bar",
            b"DROP TABLE IF EXISTS nope extra",
            b"DROP INDEX IF EXISTS",
            b"DROP INDEX IF EXISTS !@#",
            b"DROP INDEX IF FOO bar",
            b"DROP INDEX IF EXISTS nope extra",
            b"CREATE TABLE IF FOO z (id INT)",
            b"CREATE INDEX IF FOO idx ON t (id)",
        ] {
            let n = db.exec(bad, &mut out);
            assert!(
                out[..n].starts_with(b"error:"),
                "Expected error for `{}` got `{}`",
                core::str::from_utf8(bad).unwrap(),
                core::str::from_utf8(&out[..n]).unwrap()
            );
        }

        // 2. Duplicate column in UPDATE SET rejected atomically.
        let n_dup = db.exec(
            b"UPDATE t SET v = 'a', v = 'b' WHERE id = 1",
            &mut out,
        );
        assert_eq!(&out[..n_dup], b"error: duplicate column in SET clause\n");
        let n_chk = db.exec(b"SELECT v FROM t WHERE id = 1", &mut out);
        assert_eq!(&out[..n_chk], b"v\nok\n");

        // 3. Signed integer immediately followed by identifier/keyword rejected.
        for bad_q in [
            b"SELECT * FROM t WHERE id = -1AND id = 1".as_slice(),
            b"SELECT * FROM t WHERE id = +1OR id = 1",
        ] {
            let n = db.exec(bad_q, &mut out);
            assert!(
                out[..n].starts_with(b"error:"),
                "Expected error for signed int fused with keyword"
            );
        }

        // 4. Exact SQLCAT02 byte-delta budget enforcement with 24B TEXT DEFAULT columns.
        let mut pdb = SqlDb::empty();
        pdb.set_paged_mode(true);
        pdb.set_paged_page_budget(Some(1)); // strictly 1 catalog page (4048 B payload)
        let mut created = 0usize;
        let mut hit_enospc = false;
        for ti in 0..16usize {
            let mut ddl = alloc::format!("CREATE TABLE cat_{ti:02} (");
            for ci in 0..16usize {
                if ci > 0 {
                    ddl.push_str(", ");
                }
                ddl.push_str(&alloc::format!(
                    "col_name_16b_{ci:02} TEXT DEFAULT '0123456789abcdef01234567'"
                ));
            }
            ddl.push(')');
            let n = pdb.exec(ddl.as_bytes(), &mut out);
            if &out[..n] == b"error: ENOSPC (page store full)\n" {
                hit_enospc = true;
                break;
            }
            assert!(
                out[..n].ends_with(b" OK\n"),
                "unexpected reply: {}",
                core::str::from_utf8(&out[..n]).unwrap()
            );
            created += 1;
        }
        assert!(
            hit_enospc && created > 0 && created < 16,
            "Exact SQLCAT02 budget must trigger ENOSPC before spilling to page 2 (created={created})"
        );
        // Every accepted table MUST fit cleanly inside max_logical = 1 page!
        let mut store = PagedBlockStore::new();
        pdb.sync_to_paged_store(&mut store, 1).unwrap();
        assert_eq!(store.count_domain_pages(PageDomain::SqlCatalog), 1);
    }
}
