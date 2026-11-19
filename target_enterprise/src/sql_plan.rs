//! Enterprise SQL query planner and executor (`SELECT`, `INNER JOIN` / `LEFT JOIN`,
//! `GROUP BY` / `HAVING`, aggregates, `DISTINCT`, multi-column `ORDER BY`, `LIMIT`/`OFFSET`,
//! and `EXPLAIN`).
//!
//! All intermediate structures are strictly bounded in memory and CPU work so adversarial
//! queries (e.g. Cartesian cross-joins or high-cardinality `GROUP BY`) fail closed with clear
//! errors rather than exhausting kernel RAM or stalling Ring-0:
//! - Max tables in a single `SELECT`: [`SQL_MAX_JOIN_TABLES`] (`4`)
//! - Max join comparison steps: [`SQL_MAX_JOIN_WORK`] (`262,144`)
//! - Max materialized result rows: [`SQL_MAX_RESULT_ROWS`] (`4,096`)
//! - Max distinct `GROUP BY` buckets: [`SQL_MAX_GROUPS`] (`1,024`)
//! - Max `ORDER BY` sort keys: [`SQL_MAX_ORDER_COLS`] (`8`)

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::sql::{
    append_i64, append_u64, copy_str, eq_ignore_ascii_case, hash_sql_val, is_valid_ident,
    next_token, parse_i64, starts_with_ignore_case, trim_sql, CmpOp, SqlDb, SqlType, SqlVal,
    SQL_IDENT_LEN, SQL_MAX_COLS, SQL_PAGED_MAX_COLS,
};
use crate::sql_expr::{parse_expr, AggCallRef, AggFn, Expr, ExprError, ExprResolver, IndexHint};

/// Maximum tables referenced in one `SELECT` (`1` base table + up to `3` `JOIN`s).
pub(crate) const SQL_MAX_JOIN_TABLES: usize = 4;
/// Maximum join probe/comparison iterations before aborting a query.
pub(crate) const SQL_MAX_JOIN_WORK: usize = 262_144;
/// Maximum intermediate or materialized rows for `JOIN` / `GROUP` / `DISTINCT` queries.
pub(crate) const SQL_MAX_RESULT_ROWS: usize = 4096;
/// Maximum distinct groups permitted in a `GROUP BY` query.
pub(crate) const SQL_MAX_GROUPS: usize = 1024;
/// Maximum sort keys permitted in an `ORDER BY` clause.
pub(crate) const SQL_MAX_ORDER_COLS: usize = 8;

/// Non-truncating output buffer writer (`false` on overflow, never silently cuts off).
pub(crate) struct OutWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> OutWriter<'a> {
    /// Wrap destination slice `buf`.
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            overflow: false,
        }
    }

    /// Append raw bytes; sets `overflow` if insufficient space remains.
    pub(crate) fn push_bytes(&mut self, src: &[u8]) {
        if self.overflow {
            return;
        }
        let Some(end) = self.pos.checked_add(src.len()) else {
            self.overflow = true;
            return;
        };
        if end > self.buf.len() {
            self.overflow = true;
            return;
        }
        self.buf[self.pos..end].copy_from_slice(src);
        self.pos = end;
    }

    /// Append decimal `u64`.
    pub(crate) fn push_u64(&mut self, val: u64) {
        let mut tmp = [0u8; 24];
        let n = append_u64(&mut tmp, 0, val);
        self.push_bytes(&tmp[..n]);
    }

    /// Append decimal `i64`.
    pub(crate) fn push_i64(&mut self, val: i64) {
        let mut tmp = [0u8; 24];
        let n = append_i64(&mut tmp, 0, val);
        self.push_bytes(&tmp[..n]);
    }

    /// Append formatted [`SqlVal`] (`NULL` for [`SqlVal::Null`]).
    pub(crate) fn push_val(&mut self, val: &SqlVal) {
        match val {
            SqlVal::Null => self.push_bytes(b"NULL"),
            SqlVal::Int(v) => self.push_i64(*v),
            SqlVal::Text(b, len) => {
                let l = (*len as usize).min(b.len());
                self.push_bytes(&b[..l]);
            }
        }
    }

    /// Finalize buffer, overwriting with an explicit overflow error if any write exceeded `buf`.
    ///
    /// When `owner == SQL_OWNER_TRIAD`, returns `buf.len()` after writing the error prefix and
    /// zero-filling the tail so `OsShell::exec_triad_rpc`'s `n >= out.len()` sentinel triggers
    /// `TriadRpcError::OutputTooLarge` (HTTP `413`) instead of returning `200 OK`.
    pub(crate) fn finish_for_owner(self, owner: u64) -> usize {
        if self.overflow {
            Self::overflow_for_owner(self.buf, owner)
        } else {
            self.pos
        }
    }

    /// Write the explicit overflow error into `buf` for `owner` without returning truncated data.
    pub(crate) fn overflow_for_owner(buf: &mut [u8], owner: u64) -> usize {
        let n = copy_str(b"error: result exceeds output buffer\n", buf);
        if owner == crate::sql::SQL_OWNER_TRIAD {
            buf[n..].fill(0);
            return buf.len();
        }
        n
    }
}

/// Join flavor supported by the query planner.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum JoinKind {
    Inner,
    Left,
}

/// Single table entry in a [`JoinedSchema`].
#[derive(Clone, Debug)]
struct TableRef {
    table_idx: usize,
    table_name: [u8; SQL_IDENT_LEN],
    table_name_len: u8,
    alias: [u8; SQL_IDENT_LEN],
    alias_len: u8,
    has_explicit_alias: bool,
    col_offset: usize,
    col_count: usize,
}

impl TableRef {
    fn qualifier_bytes(&self) -> &[u8] {
        if self.has_explicit_alias {
            &self.alias[..self.alias_len as usize]
        } else {
            &self.table_name[..self.table_name_len as usize]
        }
    }
}

/// Flattened multi-table column metadata for a `SELECT` query.
#[derive(Clone, Debug)]
struct JoinedSchema {
    tables: Vec<TableRef>,
    /// `(table_ref_idx, col_idx_in_table, col_name, col_name_len, col_type)` for every flat slot.
    cols: Vec<(usize, usize, [u8; SQL_IDENT_LEN], u8, SqlType)>,
}

impl JoinedSchema {
    fn new() -> Self {
        Self {
            tables: Vec::new(),
            cols: Vec::new(),
        }
    }

    fn push_table(
        &mut self,
        db: &SqlDb,
        table_idx: usize,
        alias_opt: Option<&[u8]>,
    ) -> Result<usize, &'static [u8]> {
        let tbl = db.table_at(table_idx);
        let qualifier = alias_opt.unwrap_or_else(|| tbl.name_bytes());
        let mut i = 0usize;
        while i < self.tables.len() {
            if eq_ignore_ascii_case(self.tables[i].qualifier_bytes(), qualifier) {
                return Err(b"error: duplicate table or alias in FROM/JOIN\n");
            }
            i += 1;
        }
        let tref_idx = self.tables.len();
        let col_offset = self.cols.len();
        let col_count = tbl.col_count as usize;
        let mut alias = [0u8; SQL_IDENT_LEN];
        let mut alias_len = 0u8;
        let has_explicit_alias = alias_opt.is_some();
        if let Some(al) = alias_opt {
            alias[..al.len()].copy_from_slice(al);
            alias_len = al.len() as u8;
        }
        self.tables.push(TableRef {
            table_idx,
            table_name: tbl.name,
            table_name_len: tbl.name_len,
            alias,
            alias_len,
            has_explicit_alias,
            col_offset,
            col_count,
        });
        let mut c = 0usize;
        while c < col_count {
            let col = tbl.col_at(c);
            self.cols
                .push((tref_idx, c, col.name, col.name_len, col.col_type));
            c += 1;
        }
        Ok(col_offset)
    }

    fn resolve_within(
        &self,
        active_tables: usize,
        table: Option<&[u8]>,
        col: &[u8],
    ) -> Result<(usize, SqlType), ExprError> {
        if col.is_empty() || col.len() > SQL_IDENT_LEN {
            return Err(ExprError::IdentTooLong);
        }
        if let Some(q) = table {
            if q.is_empty() || q.len() > SQL_IDENT_LEN {
                return Err(ExprError::IdentTooLong);
            }
            let mut found_tref = None;
            let mut i = 0usize;
            while i < active_tables.min(self.tables.len()) {
                let tr = &self.tables[i];
                let matches_qual = eq_ignore_ascii_case(tr.qualifier_bytes(), q)
                    || (!tr.has_explicit_alias
                        && eq_ignore_ascii_case(&tr.table_name[..tr.table_name_len as usize], q));
                if matches_qual {
                    found_tref = Some(i);
                    break;
                }
                i += 1;
            }
            let Some(ti) = found_tref else {
                return Err(ExprError::UnknownColumn);
            };
            let tr = &self.tables[ti];
            let mut c = 0usize;
            while c < tr.col_count {
                let flat = tr.col_offset + c;
                let (_, _, ref nm, nlen, ty) = self.cols[flat];
                if eq_ignore_ascii_case(&nm[..nlen as usize], col) {
                    return Ok((flat, ty));
                }
                c += 1;
            }
            return Err(ExprError::UnknownColumn);
        }

        let mut matched: Option<(usize, SqlType)> = None;
        let mut i = 0usize;
        while i < active_tables.min(self.tables.len()) {
            let tr = &self.tables[i];
            let mut c = 0usize;
            while c < tr.col_count {
                let flat = tr.col_offset + c;
                let (_, _, ref nm, nlen, ty) = self.cols[flat];
                if eq_ignore_ascii_case(&nm[..nlen as usize], col) {
                    if matched.is_some() {
                        return Err(ExprError::AmbiguousColumn);
                    }
                    matched = Some((flat, ty));
                }
                c += 1;
            }
            i += 1;
        }
        matched.ok_or(ExprError::UnknownColumn)
    }

    fn is_col_name_unique(&self, col_name: &[u8]) -> bool {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < self.cols.len() {
            let (_, _, ref nm, nlen, _) = self.cols[i];
            if eq_ignore_ascii_case(&nm[..nlen as usize], col_name) {
                count += 1;
            }
            i += 1;
        }
        count == 1
    }

    fn col_name_bytes(&self, flat: usize) -> &[u8] {
        let (_, _, ref nm, nlen, _) = self.cols[flat];
        &nm[..nlen as usize]
    }
}

struct ScopeResolver<'a> {
    schema: &'a JoinedSchema,
    active_tables: usize,
}

impl ExprResolver for ScopeResolver<'_> {
    fn resolve_col(
        &self,
        table: Option<&[u8]>,
        col: &[u8],
    ) -> Result<(usize, SqlType), ExprError> {
        self.schema.resolve_within(self.active_tables, table, col)
    }
}

/// Concrete aggregate specification bound to a flat column slot (`None` for `COUNT(*)`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct BoundAgg {
    func: AggFn,
    col_slot: Option<usize>,
    result_type: SqlType,
}

impl BoundAgg {
    fn from_call(schema: &JoinedSchema, call: AggCallRef<'_>) -> Result<Self, ExprError> {
        match call.func {
            AggFn::CountStar => Ok(Self {
                func: AggFn::CountStar,
                col_slot: None,
                result_type: SqlType::Int,
            }),
            AggFn::CountCol => {
                let Some(cname) = call.col else {
                    return Err(ExprError::Malformed);
                };
                let (slot, _) = schema.resolve_within(schema.tables.len(), call.table, cname)?;
                Ok(Self {
                    func: AggFn::CountCol,
                    col_slot: Some(slot),
                    result_type: SqlType::Int,
                })
            }
            AggFn::Sum | AggFn::Avg => {
                let Some(cname) = call.col else {
                    return Err(ExprError::Malformed);
                };
                let (slot, ty) = schema.resolve_within(schema.tables.len(), call.table, cname)?;
                if ty != SqlType::Int {
                    return Err(ExprError::TypeMismatch);
                }
                Ok(Self {
                    func: call.func,
                    col_slot: Some(slot),
                    result_type: SqlType::Int,
                })
            }
            AggFn::Min | AggFn::Max => {
                let Some(cname) = call.col else {
                    return Err(ExprError::Malformed);
                };
                let (slot, ty) = schema.resolve_within(schema.tables.len(), call.table, cname)?;
                Ok(Self {
                    func: call.func,
                    col_slot: Some(slot),
                    result_type: ty,
                })
            }
        }
    }
}

/// Per-group running accumulator for one [`BoundAgg`].
#[derive(Clone, Debug)]
struct AggState {
    count_all: u64,
    count_non_null: u64,
    sum: i128,
    min_val: Option<SqlVal>,
    max_val: Option<SqlVal>,
}

impl AggState {
    const fn new() -> Self {
        Self {
            count_all: 0,
            count_non_null: 0,
            sum: 0,
            min_val: None,
            max_val: None,
        }
    }

    fn feed(&mut self, spec: BoundAgg, row: &[SqlVal]) {
        self.count_all = self.count_all.saturating_add(1);
        let Some(slot) = spec.col_slot else {
            return;
        };
        let Some(&val) = row.get(slot) else {
            return;
        };
        if matches!(val, SqlVal::Null) {
            return;
        }
        self.count_non_null = self.count_non_null.saturating_add(1);
        if let SqlVal::Int(v) = val {
            self.sum = self.sum.saturating_add(v as i128);
        }
        match self.min_val {
            None => self.min_val = Some(val),
            Some(cur) => {
                if val.cmp_order(&cur) == Ordering::Less {
                    self.min_val = Some(val);
                }
            }
        }
        match self.max_val {
            None => self.max_val = Some(val),
            Some(cur) => {
                if val.cmp_order(&cur) == Ordering::Greater {
                    self.max_val = Some(val);
                }
            }
        }
    }

    fn finalize(&self, spec: BoundAgg, legacy_zero_on_empty: bool) -> SqlVal {
        match spec.func {
            AggFn::CountStar => SqlVal::Int(self.count_all.min(i64::MAX as u64) as i64),
            AggFn::CountCol => SqlVal::Int(self.count_non_null.min(i64::MAX as u64) as i64),
            AggFn::Sum => {
                if self.count_non_null == 0 {
                    if legacy_zero_on_empty && self.count_all == 0 {
                        SqlVal::Int(0)
                    } else {
                        SqlVal::Null
                    }
                } else {
                    SqlVal::Int(self.sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
                }
            }
            AggFn::Avg => {
                if self.count_non_null == 0 {
                    if legacy_zero_on_empty && self.count_all == 0 {
                        SqlVal::Int(0)
                    } else {
                        SqlVal::Null
                    }
                } else {
                    let avg = self.sum / (self.count_non_null as i128);
                    SqlVal::Int(avg.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
                }
            }
            AggFn::Min => match self.min_val {
                Some(v) => v,
                None => {
                    if legacy_zero_on_empty && self.count_all == 0 && spec.result_type == SqlType::Int
                    {
                        SqlVal::Int(0)
                    } else {
                        SqlVal::Null
                    }
                }
            },
            AggFn::Max => match self.max_val {
                Some(v) => v,
                None => {
                    if legacy_zero_on_empty && self.count_all == 0 && spec.result_type == SqlType::Int
                    {
                        SqlVal::Int(0)
                    } else {
                        SqlVal::Null
                    }
                }
            },
        }
    }
}

/// Source value for a projected or `ORDER BY` item.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ValueRef {
    /// Column at flat index inside [`JoinedSchema`].
    Col(usize),
    /// Aggregate at index inside [`SelectPlan::aggs`].
    Agg(usize),
}

/// One projected column in `SELECT`.
#[derive(Clone, Debug)]
struct ProjCol {
    source: ValueRef,
    header: Vec<u8>,
    alias: Option<Vec<u8>>,
}

/// One `JOIN` step in [`SelectPlan`].
#[derive(Clone, Debug)]
struct JoinStep {
    kind: JoinKind,
    right_col_offset: usize,
    right_table_idx: usize,
    on_expr: Expr,
    equi_pair: Option<(usize, usize)>,
}

/// One `ORDER BY` key.
#[derive(Copy, Clone, Debug)]
struct OrderKey {
    source: ValueRef,
    desc: bool,
}

/// Compiled `SELECT` execution plan (used for both execution and `EXPLAIN`).
#[derive(Clone, Debug)]
pub(crate) struct SelectPlan {
    schema: JoinedSchema,
    joins: Vec<JoinStep>,
    distinct: bool,
    proj: Vec<ProjCol>,
    where_expr: Option<Expr>,
    group_cols: Vec<usize>,
    aggs: Vec<BoundAgg>,
    having_expr: Option<Expr>,
    order_keys: Vec<OrderKey>,
    limit: Option<usize>,
    offset: usize,
}

/// Resolver for `HAVING` expressions: maps group columns -> `0..group_cols.len()`
/// and aggregates -> `group_cols.len() + agg_idx`.
struct HavingResolver<'a> {
    schema: &'a JoinedSchema,
    group_cols: &'a [usize],
    proj: &'a [ProjCol],
    aggs: &'a mut Vec<BoundAgg>,
}

impl HavingResolver<'_> {
    fn intern_agg(&mut self, spec: BoundAgg) -> (usize, SqlType) {
        let mut i = 0usize;
        while i < self.aggs.len() {
            if self.aggs[i] == spec {
                return (self.group_cols.len() + i, spec.result_type);
            }
            i += 1;
        }
        let idx = self.aggs.len();
        self.aggs.push(spec);
        (self.group_cols.len() + idx, spec.result_type)
    }
}

impl ExprResolver for HavingResolver<'_> {
    fn resolve_col(
        &self,
        table: Option<&[u8]>,
        col: &[u8],
    ) -> Result<(usize, SqlType), ExprError> {
        // Check explicit projection aliases first when unqualified.
        if table.is_none() {
            let mut p = 0usize;
            while p < self.proj.len() {
                if let Some(ref al) = self.proj[p].alias
                    && eq_ignore_ascii_case(al, col)
                {
                    return match self.proj[p].source {
                        ValueRef::Agg(ai) => {
                            Ok((self.group_cols.len() + ai, self.aggs[ai].result_type))
                        }
                        ValueRef::Col(flat) => {
                            let mut g = 0usize;
                            while g < self.group_cols.len() {
                                if self.group_cols[g] == flat {
                                    return Ok((g, self.schema.cols[flat].4));
                                }
                                g += 1;
                            }
                            Err(ExprError::UnknownColumn)
                        }
                    };
                }
                p += 1;
            }
        }
        let (flat, ty) = self
            .schema
            .resolve_within(self.schema.tables.len(), table, col)?;
        let mut g = 0usize;
        while g < self.group_cols.len() {
            if self.group_cols[g] == flat {
                return Ok((g, ty));
            }
            g += 1;
        }
        Err(ExprError::UnknownColumn)
    }

    fn resolve_agg(&mut self, call: AggCallRef<'_>) -> Result<(usize, SqlType), ExprError> {
        let spec = BoundAgg::from_call(self.schema, call)?;
        Ok(self.intern_agg(spec))
    }
}

/// Top-level clause kind recognized while splitting a `SELECT` tail.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ClauseKind {
    Where,
    GroupBy,
    Having,
    OrderBy,
    Limit,
    Offset,
}

impl ClauseKind {
    const fn rank(self) -> u8 {
        match self {
            ClauseKind::Where => 1,
            ClauseKind::GroupBy => 2,
            ClauseKind::Having => 3,
            ClauseKind::OrderBy => 4,
            ClauseKind::Limit => 5,
            ClauseKind::Offset => 6,
        }
    }
}

/// Scan `s` outside quotes and parentheses for top-level `SELECT` clause keywords.
fn scan_select_clauses(s: &[u8]) -> Result<Vec<(ClauseKind, usize, usize)>, &'static [u8]> {
    let mut found: Vec<(ClauseKind, usize, usize)> = Vec::new();
    let mut i = 0usize;
    let n = s.len();
    let mut depth = 0usize;
    let mut quote = 0u8;

    while i < n {
        let b = s[i];
        if quote != 0 {
            if b == quote {
                if i + 1 < n && s[i + 1] == quote {
                    i += 2;
                    continue;
                }
                quote = 0;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = b;
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            if depth == 0 {
                return Err(b"error: unmatched ')' in SELECT\n");
            }
            depth -= 1;
            i += 1;
            continue;
        }
        if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') {
            let left_ok = i == 0 || matches!(s[i - 1], b' ' | b'\t' | b'\r' | b'\n');
            let start = i;
            i += 1;
            while i < n && (s[i].is_ascii_alphanumeric() || s[i] == b'_') {
                i += 1;
            }
            let right_ok = i == n || matches!(s[i], b' ' | b'\t' | b'\r' | b'\n');
            if !left_ok || !right_ok {
                continue;
            }
            let word = &s[start..i];
            if eq_ignore_ascii_case(word, b"WHERE") {
                found.push((ClauseKind::Where, start, i));
            } else if eq_ignore_ascii_case(word, b"GROUP") {
                let mut j = i;
                while j < n && matches!(s[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                let by_start = j;
                while j < n && (s[j].is_ascii_alphanumeric() || s[j] == b'_') {
                    j += 1;
                }
                let by_right_ok = j == n || matches!(s[j], b' ' | b'\t' | b'\r' | b'\n');
                if !by_right_ok || !eq_ignore_ascii_case(&s[by_start..j], b"BY") {
                    return Err(b"error: expected GROUP BY <col>\n");
                }
                found.push((ClauseKind::GroupBy, start, j));
                i = j;
            } else if eq_ignore_ascii_case(word, b"HAVING") {
                found.push((ClauseKind::Having, start, i));
            } else if eq_ignore_ascii_case(word, b"ORDER") {
                let mut j = i;
                while j < n && matches!(s[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                let by_start = j;
                while j < n && (s[j].is_ascii_alphanumeric() || s[j] == b'_') {
                    j += 1;
                }
                let by_right_ok = j == n || matches!(s[j], b' ' | b'\t' | b'\r' | b'\n');
                if !by_right_ok || !eq_ignore_ascii_case(&s[by_start..j], b"BY") {
                    return Err(b"error: expected ORDER BY <col> [ASC|DESC]\n");
                }
                found.push((ClauseKind::OrderBy, start, j));
                i = j;
            } else if eq_ignore_ascii_case(word, b"LIMIT") {
                found.push((ClauseKind::Limit, start, i));
            } else if eq_ignore_ascii_case(word, b"OFFSET") {
                found.push((ClauseKind::Offset, start, i));
            }
            continue;
        }
        i += 1;
    }
    if quote != 0 {
        return Err(b"error: unterminated string literal\n");
    }
    if depth != 0 {
        return Err(b"error: unmatched '(' in SELECT\n");
    }
    // Validate clause ordering and disallow duplicates.
    let mut prev_rank = 0u8;
    let mut k = 0usize;
    while k < found.len() {
        let r = found[k].0.rank();
        if r <= prev_rank {
            return Err(b"error: duplicate or out-of-order SQL clause\n");
        }
        prev_rank = r;
        k += 1;
    }
    Ok(found)
}

/// Find the first top-level (depth 0, outside quotes) occurrence of `kw` in `s`.
fn find_top_level_keyword<'a>(s: &'a [u8], kw: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let mut i = 0usize;
    let n = s.len();
    let mut depth = 0usize;
    let mut quote = 0u8;
    while i < n {
        let b = s[i];
        if quote != 0 {
            if b == quote {
                if i + 1 < n && s[i + 1] == quote {
                    i += 2;
                    continue;
                }
                quote = 0;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = b;
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && i + kw.len() <= n {
            let left_ok = i == 0 || matches!(s[i - 1], b' ' | b'\t' | b'\r' | b'\n');
            let right_ok =
                i + kw.len() == n || matches!(s[i + kw.len()], b' ' | b'\t' | b'\r' | b'\n');
            if left_ok && right_ok && eq_ignore_ascii_case(&s[i..i + kw.len()], kw) {
                return Some((&s[..i], &s[i + kw.len()..]));
            }
        }
        i += 1;
    }
    None
}

/// Split `s` on top-level commas (outside quotes and parentheses).
fn split_top_level_commas(s: &[u8]) -> Result<Vec<&[u8]>, &'static [u8]> {
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let n = s.len();
    let mut depth = 0usize;
    let mut quote = 0u8;

    while i < n {
        let b = s[i];
        if quote != 0 {
            if b == quote {
                if i + 1 < n && s[i + 1] == quote {
                    i += 2;
                    continue;
                }
                quote = 0;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = b;
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            if depth == 0 {
                return Err(b"error: unmatched ')'\n");
            }
            depth -= 1;
        } else if b == b',' && depth == 0 {
            parts.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if quote != 0 || depth != 0 {
        return Err(b"error: malformed expression list\n");
    }
    parts.push(&s[start..n]);
    Ok(parts)
}

fn is_join_keyword(w: &[u8]) -> bool {
    eq_ignore_ascii_case(w, b"INNER")
        || eq_ignore_ascii_case(w, b"LEFT")
        || eq_ignore_ascii_case(w, b"RIGHT")
        || eq_ignore_ascii_case(w, b"FULL")
        || eq_ignore_ascii_case(w, b"CROSS")
        || eq_ignore_ascii_case(w, b"JOIN")
        || eq_ignore_ascii_case(w, b"ON")
}

fn is_reserved_alias(w: &[u8]) -> bool {
    is_join_keyword(w)
        || eq_ignore_ascii_case(w, b"WHERE")
        || eq_ignore_ascii_case(w, b"GROUP")
        || eq_ignore_ascii_case(w, b"HAVING")
        || eq_ignore_ascii_case(w, b"ORDER")
        || eq_ignore_ascii_case(w, b"LIMIT")
        || eq_ignore_ascii_case(w, b"OFFSET")
        || eq_ignore_ascii_case(w, b"AS")
        || eq_ignore_ascii_case(w, b"OUTER")
}

type FromJoinsRes<'a> = Result<(&'a [u8], Vec<(JoinKind, &'a [u8], &'a [u8])>), &'static [u8]>;
type SliceAliasRes<'a> = Result<(&'a [u8], Option<&'a [u8]>), &'static [u8]>;
type ColRefRes<'a> = Result<(Option<&'a [u8]>, &'a [u8]), &'static [u8]>;

/// Split `from_clause` into `(base_table_part, Vec<(JoinKind, table_part, on_raw)>)`.
fn split_from_and_joins(s: &[u8]) -> FromJoinsRes<'_> {
    // Scan top-level words to locate each `[INNER | LEFT [OUTER]] JOIN` boundary.
    let mut join_marks: Vec<(JoinKind, usize, usize)> = Vec::new();
    let mut i = 0usize;
    let n = s.len();
    let mut depth = 0usize;
    let mut quote = 0u8;

    while i < n {
        let b = s[i];
        if quote != 0 {
            if b == quote {
                if i + 1 < n && s[i + 1] == quote {
                    i += 2;
                    continue;
                }
                quote = 0;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = b;
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') {
            let left_ok = i == 0 || matches!(s[i - 1], b' ' | b'\t' | b'\r' | b'\n');
            let start = i;
            i += 1;
            while i < n && (s[i].is_ascii_alphanumeric() || s[i] == b'_') {
                i += 1;
            }
            let right_ok = i == n || matches!(s[i], b' ' | b'\t' | b'\r' | b'\n');
            if !left_ok || !right_ok {
                continue;
            }
            let word = &s[start..i];
            if eq_ignore_ascii_case(word, b"RIGHT")
                || eq_ignore_ascii_case(word, b"FULL")
                || eq_ignore_ascii_case(word, b"CROSS")
            {
                return Err(b"error: only INNER JOIN and LEFT JOIN are supported\n");
            }
            if eq_ignore_ascii_case(word, b"INNER") {
                let (w2, after2_start) = next_word_span(s, i);
                if !eq_ignore_ascii_case(w2, b"JOIN") {
                    return Err(b"error: expected JOIN after INNER\n");
                }
                join_marks.push((JoinKind::Inner, start, after2_start));
                i = after2_start;
                continue;
            }
            if eq_ignore_ascii_case(word, b"LEFT") {
                let (w2, end2) = next_word_span(s, i);
                if eq_ignore_ascii_case(w2, b"OUTER") {
                    let (w3, end3) = next_word_span(s, end2);
                    if !eq_ignore_ascii_case(w3, b"JOIN") {
                        return Err(b"error: expected JOIN after LEFT OUTER\n");
                    }
                    join_marks.push((JoinKind::Left, start, end3));
                    i = end3;
                } else if eq_ignore_ascii_case(w2, b"JOIN") {
                    join_marks.push((JoinKind::Left, start, end2));
                    i = end2;
                } else {
                    return Err(b"error: expected JOIN after LEFT\n");
                }
                continue;
            }
            if eq_ignore_ascii_case(word, b"JOIN") {
                join_marks.push((JoinKind::Inner, start, i));
                continue;
            }
            continue;
        }
        i += 1;
    }

    if join_marks.len() + 1 > SQL_MAX_JOIN_TABLES {
        return Err(b"error: too many joined tables (max 4)\n");
    }
    if join_marks.is_empty() {
        return Ok((trim_sql(s), Vec::new()));
    }
    let base = trim_sql(&s[..join_marks[0].1]);
    let mut joins: Vec<(JoinKind, &[u8], &[u8])> = Vec::with_capacity(join_marks.len());
    let mut k = 0usize;
    while k < join_marks.len() {
        let (kind, _, body_start) = join_marks[k];
        let body_end = if k + 1 < join_marks.len() {
            join_marks[k + 1].1
        } else {
            s.len()
        };
        let seg = trim_sql(&s[body_start..body_end]);
        let Some((tbl_part, on_part)) = find_top_level_keyword(seg, b"ON") else {
            return Err(b"error: JOIN missing ON clause\n");
        };
        let tbl_part = trim_sql(tbl_part);
        let on_part = trim_sql(on_part);
        if tbl_part.is_empty() || on_part.is_empty() {
            return Err(b"error: malformed JOIN clause\n");
        }
        joins.push((kind, tbl_part, on_part));
        k += 1;
    }
    Ok((base, joins))
}

fn next_word_span(s: &[u8], mut i: usize) -> (&[u8], usize) {
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    let start = i;
    while i < s.len() && !matches!(s[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    (&s[start..i], i)
}

fn parse_table_and_alias(raw: &[u8]) -> SliceAliasRes<'_> {
    let raw = trim_sql(raw);
    if raw.is_empty() {
        return Err(b"error: missing table name\n");
    }
    let (tname, rest) = next_token(raw);
    if tname.len() > SQL_IDENT_LEN {
        return Err(b"error: identifier exceeds maximum length (max 16)\n");
    }
    if !is_valid_ident(tname) {
        return Err(b"error: invalid table name\n");
    }
    if rest.is_empty() {
        return Ok((tname, None));
    }
    let (w1, r1) = next_token(rest);
    let (alias, tail) = if eq_ignore_ascii_case(w1, b"AS") {
        next_token(r1)
    } else {
        (w1, r1)
    };
    if !trim_sql(tail).is_empty() {
        return Err(b"error: unexpected clause after FROM\n");
    }
    if alias.len() > SQL_IDENT_LEN {
        return Err(b"error: identifier exceeds maximum length (max 16)\n");
    }
    if alias.is_empty() || !is_valid_ident(alias) || is_reserved_alias(alias) {
        return Err(b"error: invalid table alias\n");
    }
    Ok((tname, Some(alias)))
}

fn parse_col_ref_slice(s: &[u8]) -> ColRefRes<'_> {
    let s = trim_sql(s);
    if s.is_empty() {
        return Err(b"error: empty column reference\n");
    }
    let mut dot_pos: Option<usize> = None;
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b'.' {
            if dot_pos.is_some() {
                return Err(b"error: malformed qualified column reference\n");
            }
            dot_pos = Some(i);
        }
        i += 1;
    }
    if let Some(dp) = dot_pos {
        let tbl = trim_sql(&s[..dp]);
        let col = trim_sql(&s[dp + 1..]);
        if tbl.len() > SQL_IDENT_LEN || col.len() > SQL_IDENT_LEN {
            return Err(b"error: identifier exceeds maximum length (max 16)\n");
        }
        if !is_valid_ident(tbl) || !is_valid_ident(col) {
            return Err(b"error: invalid qualified column name\n");
        }
        Ok((Some(tbl), col))
    } else {
        if s.len() > SQL_IDENT_LEN {
            return Err(b"error: identifier exceeds maximum length (max 16)\n");
        }
        if !is_valid_ident(s) {
            return Err(b"error: invalid column name\n");
        }
        Ok((None, s))
    }
}

/// Split optional `[AS] <alias>` off the end of a projection item (outside parens).
fn split_proj_alias(item: &[u8]) -> SliceAliasRes<'_> {
    let item = trim_sql(item);
    if item.is_empty() {
        return Err(b"error: empty column in SELECT projection\n");
    }
    if let Some((expr_part, alias_raw)) = find_top_level_keyword(item, b"AS") {
        let expr_part = trim_sql(expr_part);
        let (al, tail) = next_token(alias_raw);
        if expr_part.is_empty() || al.is_empty() || !trim_sql(tail).is_empty() {
            return Err(b"error: malformed AS alias in SELECT\n");
        }
        if al.len() > SQL_IDENT_LEN {
            return Err(b"error: identifier exceeds maximum length (max 16)\n");
        }
        if !is_valid_ident(al) {
            return Err(b"error: invalid column alias\n");
        }
        return Ok((expr_part, Some(al)));
    }
    // Check for space-separated implicit alias (e.g. `COUNT(*) cnt` or `t.a col_a`),
    // only after closing ')' or after first identifier token.
    let mut depth = 0usize;
    let mut split_at: Option<usize> = None;
    let mut i = 0usize;
    while i < item.len() {
        let b = item[i];
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            split_at = Some(i);
            break;
        }
        i += 1;
    }
    if let Some(sp) = split_at {
        let expr_part = trim_sql(&item[..sp]);
        let (al, tail) = next_token(&item[sp..]);
        if !trim_sql(tail).is_empty() {
            return Err(b"error: malformed SELECT projection\n");
        }
        if al.len() > SQL_IDENT_LEN {
            return Err(b"error: identifier exceeds maximum length (max 16)\n");
        }
        if !is_valid_ident(al) {
            return Err(b"error: invalid column alias\n");
        }
        return Ok((expr_part, Some(al)));
    }
    Ok((item, None))
}

fn try_parse_agg_expr(expr_raw: &[u8]) -> Result<Option<AggCallRef<'_>>, &'static [u8]> {
    let expr_raw = trim_sql(expr_raw);
    let mut lparen: Option<usize> = None;
    let mut i = 0usize;
    while i < expr_raw.len() {
        if expr_raw[i] == b'(' {
            lparen = Some(i);
            break;
        }
        i += 1;
    }
    let Some(lp) = lparen else {
        return Ok(None);
    };
    if expr_raw.last() != Some(&b')') || lp + 1 >= expr_raw.len() - 1 {
        return Err(b"error: malformed aggregate expression\n");
    }
    let fn_name = trim_sql(&expr_raw[..lp]);
    let arg = trim_sql(&expr_raw[lp + 1..expr_raw.len() - 1]);
    if arg.is_empty() {
        return Err(b"error: empty argument in aggregate\n");
    }
    if eq_ignore_ascii_case(fn_name, b"COUNT") {
        if arg == b"*" {
            return Ok(Some(AggCallRef {
                func: AggFn::CountStar,
                table: None,
                col: None,
            }));
        }
        let (tbl, col) = parse_col_ref_slice(arg)?;
        return Ok(Some(AggCallRef {
            func: AggFn::CountCol,
            table: tbl,
            col: Some(col),
        }));
    }
    let func = if eq_ignore_ascii_case(fn_name, b"SUM") {
        AggFn::Sum
    } else if eq_ignore_ascii_case(fn_name, b"MIN") {
        AggFn::Min
    } else if eq_ignore_ascii_case(fn_name, b"MAX") {
        AggFn::Max
    } else if eq_ignore_ascii_case(fn_name, b"AVG") {
        AggFn::Avg
    } else {
        return Err(b"error: unknown aggregate function\n");
    };
    let (tbl, col) = parse_col_ref_slice(arg)?;
    Ok(Some(AggCallRef {
        func,
        table: tbl,
        col: Some(col),
    }))
}

fn format_agg_header(spec: BoundAgg, schema: &JoinedSchema, legacy_single: bool) -> Vec<u8> {
    let mut h = Vec::new();
    if legacy_single {
        match spec.func {
            AggFn::CountStar | AggFn::CountCol => h.extend_from_slice(b"count"),
            AggFn::Sum => h.extend_from_slice(b"sum"),
            AggFn::Min => h.extend_from_slice(b"min"),
            AggFn::Max => h.extend_from_slice(b"max"),
            AggFn::Avg => h.extend_from_slice(b"avg"),
        }
        return h;
    }
    match spec.func {
        AggFn::CountStar => h.extend_from_slice(b"count(*)"),
        AggFn::CountCol => {
            h.extend_from_slice(b"count(");
            if let Some(s) = spec.col_slot {
                h.extend_from_slice(schema.col_name_bytes(s));
            }
            h.push(b')');
        }
        AggFn::Sum => {
            h.extend_from_slice(b"sum(");
            if let Some(s) = spec.col_slot {
                h.extend_from_slice(schema.col_name_bytes(s));
            }
            h.push(b')');
        }
        AggFn::Min => {
            h.extend_from_slice(b"min(");
            if let Some(s) = spec.col_slot {
                h.extend_from_slice(schema.col_name_bytes(s));
            }
            h.push(b')');
        }
        AggFn::Max => {
            h.extend_from_slice(b"max(");
            if let Some(s) = spec.col_slot {
                h.extend_from_slice(schema.col_name_bytes(s));
            }
            h.push(b')');
        }
        AggFn::Avg => {
            h.extend_from_slice(b"avg(");
            if let Some(s) = spec.col_slot {
                h.extend_from_slice(schema.col_name_bytes(s));
            }
            h.push(b')');
        }
    }
    h
}

/// Parse and compile a full `SELECT` statement (after the leading `SELECT` keyword).
pub(crate) fn plan_select(db: &SqlDb, rest: &[u8]) -> Result<SelectPlan, &'static [u8]> {
    let Some((proj_part, after_from)) = find_top_level_keyword(rest, b"FROM") else {
        return Err(b"error: SELECT missing FROM clause\n");
    };
    let mut proj_raw = trim_sql(proj_part);
    let mut distinct = false;
    if starts_with_ignore_case(proj_raw, b"DISTINCT")
        && proj_raw.len() > 8
        && matches!(proj_raw[8], b' ' | b'\t' | b'\r' | b'\n')
    {
        distinct = true;
        proj_raw = trim_sql(&proj_raw[8..]);
    }
    if proj_raw.is_empty() {
        return Err(b"error: empty column in SELECT projection\n");
    }

    let after_from = trim_sql(after_from);
    let clauses = scan_select_clauses(after_from)?;

    let from_end = clauses.first().map(|c| c.1).unwrap_or(after_from.len());
    let from_raw = trim_sql(&after_from[..from_end]);
    let mut where_raw: Option<&[u8]> = None;
    let mut group_raw: Option<&[u8]> = None;
    let mut having_raw: Option<&[u8]> = None;
    let mut order_raw: Option<&[u8]> = None;
    let mut limit_raw: Option<&[u8]> = None;
    let mut offset_raw: Option<&[u8]> = None;

    let mut ci = 0usize;
    while ci < clauses.len() {
        let (kind, _, val_start) = clauses[ci];
        let val_end = if ci + 1 < clauses.len() {
            clauses[ci + 1].1
        } else {
            after_from.len()
        };
        let slice = trim_sql(&after_from[val_start..val_end]);
        match kind {
            ClauseKind::Where => where_raw = Some(slice),
            ClauseKind::GroupBy => group_raw = Some(slice),
            ClauseKind::Having => having_raw = Some(slice),
            ClauseKind::OrderBy => order_raw = Some(slice),
            ClauseKind::Limit => limit_raw = Some(slice),
            ClauseKind::Offset => offset_raw = Some(slice),
        }
        ci += 1;
    }

    // 1. Parse FROM + JOINs into `JoinedSchema`.
    let (base_raw, join_raws) = split_from_and_joins(from_raw)?;
    let (base_tname, base_alias) = parse_table_and_alias(base_raw)?;
    let Some(base_t_idx) = db.find_table(base_tname) else {
        return Err(b"error: table not found\n");
    };
    let mut schema = JoinedSchema::new();
    schema.push_table(db, base_t_idx, base_alias)?;

    let mut joins: Vec<JoinStep> = Vec::with_capacity(join_raws.len());
    let mut ji = 0usize;
    while ji < join_raws.len() {
        let (kind, tbl_part, on_raw) = join_raws[ji];
        let (jtname, jalias) = parse_table_and_alias(tbl_part)?;
        let Some(jt_idx) = db.find_table(jtname) else {
            return Err(b"error: table not found\n");
        };
        let right_offset = schema.push_table(db, jt_idx, jalias)?;
        let mut resolver = ScopeResolver {
            schema: &schema,
            active_tables: schema.tables.len(),
        };
        let on_expr =
            parse_expr(on_raw, &mut resolver).map_err(|e| e.clause_msg(false))?;
        let equi_pair = on_expr.extract_equi_join_pair(right_offset);
        joins.push(JoinStep {
            kind,
            right_col_offset: right_offset,
            right_table_idx: jt_idx,
            on_expr,
            equi_pair,
        });
        ji += 1;
    }

    // 2. Parse optional WHERE.
    let where_expr = if let Some(w) = where_raw {
        if w.is_empty() {
            return Err(b"error: malformed WHERE condition\n");
        }
        let mut resolver = ScopeResolver {
            schema: &schema,
            active_tables: schema.tables.len(),
        };
        Some(parse_expr(w, &mut resolver).map_err(|e| e.where_msg())?)
    } else {
        None
    };

    // 3. Parse optional GROUP BY.
    let mut group_cols: Vec<usize> = Vec::new();
    if let Some(g) = group_raw {
        if g.is_empty() {
            return Err(b"error: empty GROUP BY clause\n");
        }
        let parts = split_top_level_commas(g)?;
        let mut gi = 0usize;
        while gi < parts.len() {
            let item = trim_sql(parts[gi]);
            if item.is_empty() {
                return Err(b"error: empty column in GROUP BY\n");
            }
            let (tbl, col) = parse_col_ref_slice(item)?;
            let (flat, _) = schema
                .resolve_within(schema.tables.len(), tbl, col)
                .map_err(|e| match e {
                    ExprError::AmbiguousColumn => {
                        b"error: ambiguous column name (qualify with table.col)\n".as_slice()
                    }
                    _ => b"error: unknown column in GROUP BY\n".as_slice(),
                })?;
            if !group_cols.contains(&flat) {
                if group_cols.len() >= SQL_PAGED_MAX_COLS {
                    return Err(b"error: too many GROUP BY columns\n");
                }
                group_cols.push(flat);
            }
            gi += 1;
        }
    }

    // 4. Parse projection list.
    let max_proj = if !joins.is_empty() {
        SQL_PAGED_MAX_COLS * 2
    } else if db.is_paged_mode() {
        SQL_PAGED_MAX_COLS
    } else {
        SQL_MAX_COLS
    };
    let proj_parts = split_top_level_commas(proj_raw)?;
    let mut aggs: Vec<BoundAgg> = Vec::new();
    let mut proj: Vec<ProjCol> = Vec::new();
    let single_proj_item = proj_parts.len() == 1 && group_cols.is_empty() && having_raw.is_none();

    let mut pi = 0usize;
    while pi < proj_parts.len() {
        let raw_item = trim_sql(proj_parts[pi]);
        if raw_item.is_empty() {
            return Err(b"error: empty column in SELECT projection\n");
        }
        if raw_item == b"*" {
            let mut fc = 0usize;
            while fc < schema.cols.len() {
                if proj.len() >= max_proj {
                    return if db.is_paged_mode() || !joins.is_empty() {
                        Err(b"error: too many projected columns\n")
                    } else {
                        Err(b"error: too many projected columns (max 4)\n")
                    };
                }
                let hdr = build_col_header(&schema, fc, false);
                proj.push(ProjCol {
                    source: ValueRef::Col(fc),
                    header: hdr,
                    alias: None,
                });
                fc += 1;
            }
            pi += 1;
            continue;
        }
        // Check `alias.*`
        if raw_item.ends_with(b".*") {
            let q = trim_sql(&raw_item[..raw_item.len() - 2]);
            let mut matched_tref = None;
            let mut ti = 0usize;
            while ti < schema.tables.len() {
                if eq_ignore_ascii_case(schema.tables[ti].qualifier_bytes(), q) {
                    matched_tref = Some(ti);
                    break;
                }
                ti += 1;
            }
            let Some(tref_i) = matched_tref else {
                return Err(b"error: unknown table qualifier in SELECT projection\n");
            };
            let tr = &schema.tables[tref_i];
            let mut c = 0usize;
            while c < tr.col_count {
                if proj.len() >= max_proj {
                    return Err(b"error: too many projected columns\n");
                }
                let fc = tr.col_offset + c;
                let hdr = build_col_header(&schema, fc, true);
                proj.push(ProjCol {
                    source: ValueRef::Col(fc),
                    header: hdr,
                    alias: None,
                });
                c += 1;
            }
            pi += 1;
            continue;
        }

        if proj.len() >= max_proj {
            return if db.is_paged_mode() || !joins.is_empty() {
                Err(b"error: too many projected columns\n")
            } else {
                Err(b"error: too many projected columns (max 4)\n")
            };
        }

        let (expr_part, alias_opt) = split_proj_alias(raw_item)?;
        if let Some(agg_call) = try_parse_agg_expr(expr_part)? {
            let spec = BoundAgg::from_call(&schema, agg_call).map_err(|e| match e {
                ExprError::TypeMismatch => b"error: numeric aggregate requires INT column\n".as_slice(),
                ExprError::AmbiguousColumn => {
                    b"error: ambiguous column name (qualify with table.col)\n".as_slice()
                }
                _ => b"error: unknown column in aggregate\n".as_slice(),
            })?;
            let agg_idx = intern_agg_vec(&mut aggs, spec);
            let header = if let Some(al) = alias_opt {
                al.to_vec()
            } else {
                format_agg_header(spec, &schema, single_proj_item)
            };
            proj.push(ProjCol {
                source: ValueRef::Agg(agg_idx),
                header,
                alias: alias_opt.map(|a| a.to_vec()),
            });
        } else {
            let (tbl, col) = parse_col_ref_slice(expr_part)?;
            let (flat, _) = schema
                .resolve_within(schema.tables.len(), tbl, col)
                .map_err(|e| match e {
                    ExprError::AmbiguousColumn => {
                        b"error: ambiguous column name (qualify with table.col)\n".as_slice()
                    }
                    _ => b"error: unknown column in SELECT projection\n".as_slice(),
                })?;
            let header = if let Some(al) = alias_opt {
                al.to_vec()
            } else {
                build_col_header(&schema, flat, tbl.is_some())
            };
            proj.push(ProjCol {
                source: ValueRef::Col(flat),
                header,
                alias: alias_opt.map(|a| a.to_vec()),
            });
        }
        pi += 1;
    }

    if proj.is_empty() {
        return Err(b"error: empty column in SELECT projection\n");
    }

    // 5. Parse optional HAVING (may intern extra aggregates).
    let having_expr = if let Some(h) = having_raw {
        if h.is_empty() {
            return Err(b"error: malformed HAVING condition\n");
        }
        if group_cols.is_empty() && aggs.is_empty() {
            // Allow `HAVING COUNT(*) > 1` on whole-table aggregate, otherwise reject after parsing if still no agg.
        }
        let mut hres = HavingResolver {
            schema: &schema,
            group_cols: &group_cols,
            proj: &proj,
            aggs: &mut aggs,
        };
        let parsed = parse_expr(h, &mut hres).map_err(|e| e.clause_msg(true))?;
        if group_cols.is_empty() && aggs.is_empty() {
            return Err(b"error: HAVING requires GROUP BY or aggregate\n");
        }
        Some(parsed)
    } else {
        None
    };

    // Validate GROUP BY / aggregate projection consistency.
    let is_grouped = !group_cols.is_empty() || !aggs.is_empty();
    if is_grouped {
        let mut k = 0usize;
        while k < proj.len() {
            if let ValueRef::Col(flat) = proj[k].source
                && !group_cols.contains(&flat)
            {
                return Err(b"error: projected column must appear in GROUP BY or aggregate\n");
            }
            k += 1;
        }
    }

    // 6. Parse optional multi-column ORDER BY.
    let mut order_keys: Vec<OrderKey> = Vec::new();
    if let Some(o) = order_raw {
        if o.is_empty() {
            return Err(b"error: expected ORDER BY <col> [ASC|DESC]\n");
        }
        let parts = split_top_level_commas(o)?;
        if parts.len() > SQL_MAX_ORDER_COLS {
            return Err(b"error: too many ORDER BY columns (max 8)\n");
        }
        let mut oi = 0usize;
        while oi < parts.len() {
            let seg = trim_sql(parts[oi]);
            if seg.is_empty() {
                return Err(b"error: empty item in ORDER BY\n");
            }
            // Split expression and optional ASC/DESC direction (paren-aware).
            let (expr_s, dir_s) = split_order_dir(seg)?;
            let desc = if dir_s.is_empty() || eq_ignore_ascii_case(dir_s, b"ASC") {
                false
            } else if eq_ignore_ascii_case(dir_s, b"DESC") {
                true
            } else {
                return Err(b"error: invalid ORDER BY direction\n");
            };
            let source =
                resolve_order_expr(expr_s, &schema, &proj, &group_cols, &mut aggs, is_grouped)?;
            order_keys.push(OrderKey { source, desc });
            oi += 1;
        }
    }

    // 7. Parse optional LIMIT and OFFSET.
    let limit = if let Some(l) = limit_raw {
        let (lim_tok, lim_tail) = next_token(l);
        if !trim_sql(lim_tail).is_empty() {
            return Err(b"error: unexpected tokens after LIMIT\n");
        }
        let Some(n) = parse_i64(lim_tok) else {
            return Err(b"error: invalid LIMIT value\n");
        };
        if n < 0 {
            return Err(b"error: LIMIT must be non-negative\n");
        }
        Some(n as usize)
    } else {
        None
    };

    let offset = if let Some(off) = offset_raw {
        let (off_tok, off_tail) = next_token(off);
        if !trim_sql(off_tail).is_empty() {
            return Err(b"error: unexpected tokens after OFFSET\n");
        }
        let Some(n) = parse_i64(off_tok) else {
            return Err(b"error: invalid OFFSET value\n");
        };
        if n < 0 {
            return Err(b"error: OFFSET must be non-negative\n");
        }
        n as usize
    } else {
        0usize
    };

    Ok(SelectPlan {
        schema,
        joins,
        distinct,
        proj,
        where_expr,
        group_cols,
        aggs,
        having_expr,
        order_keys,
        limit,
        offset,
    })
}

fn intern_agg_vec(aggs: &mut Vec<BoundAgg>, spec: BoundAgg) -> usize {
    let mut i = 0usize;
    while i < aggs.len() {
        if aggs[i] == spec {
            return i;
        }
        i += 1;
    }
    let idx = aggs.len();
    aggs.push(spec);
    idx
}

fn build_col_header(schema: &JoinedSchema, flat: usize, was_qualified: bool) -> Vec<u8> {
    let (tref_i, _, ref nm, nlen, _) = schema.cols[flat];
    let col_bytes = &nm[..nlen as usize];
    if schema.tables.len() > 1 && (was_qualified || !schema.is_col_name_unique(col_bytes)) {
        let qual = schema.tables[tref_i].qualifier_bytes();
        let mut out = Vec::with_capacity(qual.len() + 1 + col_bytes.len());
        out.extend_from_slice(qual);
        out.push(b'.');
        out.extend_from_slice(col_bytes);
        out
    } else {
        col_bytes.to_vec()
    }
}

fn split_order_dir(seg: &[u8]) -> Result<(&[u8], &[u8]), &'static [u8]> {
    let seg = trim_sql(seg);
    let mut depth = 0usize;
    let mut last_ws: Option<usize> = None;
    let mut i = 0usize;
    while i < seg.len() {
        let b = seg[i];
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            if depth == 0 {
                return Err(b"error: malformed ORDER BY item\n");
            }
            depth -= 1;
        } else if depth == 0 && matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            last_ws = Some(i);
            break;
        }
        i += 1;
    }
    if let Some(ws) = last_ws {
        let expr_s = trim_sql(&seg[..ws]);
        let (dir_tok, dir_tail) = next_token(&seg[ws..]);
        if !trim_sql(dir_tail).is_empty() {
            return Err(b"error: unexpected tokens after ORDER BY\n");
        }
        Ok((expr_s, dir_tok))
    } else {
        Ok((seg, &[]))
    }
}

fn resolve_order_expr(
    expr_s: &[u8],
    schema: &JoinedSchema,
    proj: &[ProjCol],
    group_cols: &[usize],
    aggs: &mut Vec<BoundAgg>,
    is_grouped: bool,
) -> Result<ValueRef, &'static [u8]> {
    if let Some(agg_call) = try_parse_agg_expr(expr_s)? {
        if !is_grouped {
            return Err(b"error: aggregate in ORDER BY requires GROUP BY or aggregate SELECT\n");
        }
        let spec = BoundAgg::from_call(schema, agg_call)
            .map_err(|_| b"error: unknown column in ORDER BY\n".as_slice())?;
        let ai = intern_agg_vec(aggs, spec);
        return Ok(ValueRef::Agg(ai));
    }
    // Check explicit projection alias first.
    let mut pi = 0usize;
    while pi < proj.len() {
        if let Some(ref al) = proj[pi].alias
            && eq_ignore_ascii_case(al, expr_s)
        {
            return Ok(proj[pi].source);
        }
        pi += 1;
    }
    let (tbl, col) = parse_col_ref_slice(expr_s).map_err(|_| b"error: unknown column in ORDER BY\n".as_slice())?;
    let (flat, _) = schema
        .resolve_within(schema.tables.len(), tbl, col)
        .map_err(|e| match e {
            ExprError::AmbiguousColumn => {
                b"error: ambiguous column name (qualify with table.col)\n".as_slice()
            }
            _ => b"error: unknown column in ORDER BY\n".as_slice(),
        })?;
    if is_grouped && !group_cols.contains(&flat) {
        return Err(b"error: ORDER BY column must appear in GROUP BY or be an aggregate\n");
    }
    Ok(ValueRef::Col(flat))
}

/// Execute a compiled [`SelectPlan`] and format results into `out` without truncation.
pub(crate) fn exec_select_plan(
    db: &mut SqlDb,
    owner: u64,
    plan: &SelectPlan,
    out: &mut [u8],
) -> usize {
    let use_committed = db.tx_active && db.tx_owner != owner;
    let is_grouped = !plan.group_cols.is_empty() || !plan.aggs.is_empty();

    if !plan.joins.is_empty() {
        db.bump_join_queries();
    }

    // Fast path: single table, no GROUP BY / aggregates / HAVING / DISTINCT.
    if plan.joins.is_empty() && !is_grouped && !plan.distinct {
        let t_idx = plan.schema.tables[0].table_idx;
        let mut matched: Vec<usize> = Vec::new();
        db.collect_matching_rows_expr(t_idx, &plan.where_expr, use_committed, &mut matched);

        if !plan.order_keys.is_empty() {
            matched.sort_by(|&ri, &rj| {
                let mut k = 0usize;
                while k < plan.order_keys.len() {
                    let ok = plan.order_keys[k];
                    if let ValueRef::Col(flat) = ok.source {
                        let va = db.visible_cell(t_idx, ri, flat, use_committed);
                        let vb = db.visible_cell(t_idx, rj, flat, use_committed);
                        let ord = va.cmp_order(&vb);
                        if ord != Ordering::Equal {
                            return if ok.desc { ord.reverse() } else { ord };
                        }
                    }
                    k += 1;
                }
                Ordering::Equal
            });
        }

        let mut w = OutWriter::new(out);
        write_header(&mut w, &plan.proj);
        let start = plan.offset.min(matched.len());
        let avail = matched.len() - start;
        let take = plan.limit.map(|l| l.min(avail)).unwrap_or(avail);
        let mut idx = 0usize;
        while idx < take {
            let r_slot = matched[start + idx];
            let mut pc = 0usize;
            while pc < plan.proj.len() {
                if pc > 0 {
                    w.push_bytes(b"|");
                }
                if let ValueRef::Col(flat) = plan.proj[pc].source {
                    let v = db.visible_cell(t_idx, r_slot, flat, use_committed);
                    w.push_val(&v);
                }
                pc += 1;
            }
            w.push_bytes(b"\n");
            idx += 1;
        }
        return w.finish_for_owner(owner);
    }

    // General path: materialize base rows -> execute JOINs -> WHERE -> GROUP/HAVING -> SORT -> DISTINCT -> OFFSET/LIMIT.
    let base_t_idx = plan.schema.tables[0].table_idx;
    let base_cols = plan.schema.tables[0].col_count;
    let mut rows: Vec<Vec<SqlVal>> = Vec::new();

    if plan.joins.is_empty() {
        let mut matched: Vec<usize> = Vec::new();
        db.collect_matching_rows_expr(base_t_idx, &plan.where_expr, use_committed, &mut matched);
        if !is_grouped && matched.len() > SQL_MAX_RESULT_ROWS {
            return copy_str(b"error: query result exceeds row limit (max 4096)\n", out);
        }
        let mut mi = 0usize;
        while mi < matched.len() {
            let r_slot = matched[mi];
            let mut vals = Vec::with_capacity(base_cols);
            let mut c = 0usize;
            while c < base_cols {
                vals.push(db.visible_cell(base_t_idx, r_slot, c, use_committed));
                c += 1;
            }
            rows.push(vals);
            mi += 1;
        }
    } else {
        // Scan base table rows.
        let r_len = db.table_at(base_t_idx).row_slots_len();
        let mut r = 0usize;
        while r < r_len {
            if db.visible_row_used(base_t_idx, r, use_committed) {
                if rows.len() >= SQL_MAX_RESULT_ROWS {
                    return copy_str(b"error: query result exceeds row limit (max 4096)\n", out);
                }
                let mut vals = Vec::with_capacity(plan.schema.cols.len());
                let mut c = 0usize;
                while c < base_cols {
                    vals.push(db.visible_cell(base_t_idx, r, c, use_committed));
                    c += 1;
                }
                rows.push(vals);
            }
            r += 1;
        }

        // Execute each JOIN step with bounded work and row caps.
        let mut work_steps = 0usize;
        let mut ji = 0usize;
        while ji < plan.joins.len() {
            let step = &plan.joins[ji];
            let rt_idx = step.right_table_idx;
            let r_cols = db.table_at(rt_idx).col_count as usize;
            let r_slots_len = db.table_at(rt_idx).row_slots_len();
            let mut right_rows: Vec<Vec<SqlVal>> = Vec::new();
            let mut rr = 0usize;
            while rr < r_slots_len {
                if db.visible_row_used(rt_idx, rr, use_committed) {
                    let mut rv = Vec::with_capacity(r_cols);
                    let mut c = 0usize;
                    while c < r_cols {
                        rv.push(db.visible_cell(rt_idx, rr, c, use_committed));
                        c += 1;
                    }
                    right_rows.push(rv);
                }
                rr += 1;
            }

            let mut next_rows: Vec<Vec<SqlVal>> = Vec::new();

            if let Some((left_slot, right_flat_slot)) = step.equi_pair {
                // Sorted hash-index probe over non-NULL right join keys (`O(R log R + L log R)`).
                let right_local = right_flat_slot.saturating_sub(step.right_col_offset);
                let mut right_index: Vec<(u64, usize)> = Vec::with_capacity(right_rows.len());
                let mut ri = 0usize;
                while ri < right_rows.len() {
                    let key_v = right_rows[ri][right_local];
                    if !matches!(key_v, SqlVal::Null) {
                        right_index.push((hash_sql_val(&key_v), ri));
                    }
                    ri += 1;
                }
                right_index.sort_unstable();

                let mut li = 0usize;
                while li < rows.len() {
                    let lrow = &rows[li];
                    let lkey = lrow[left_slot];
                    let mut matched_any = false;
                    if !matches!(lkey, SqlVal::Null) {
                        let lh = hash_sql_val(&lkey);
                        let mut idx = right_index.partition_point(|&(h, _)| h < lh);
                        while idx < right_index.len() && right_index[idx].0 == lh {
                            work_steps += 1;
                            if work_steps > SQL_MAX_JOIN_WORK {
                                return copy_str(
                                    b"error: join work limit exceeded (max 262144 comparisons)\n",
                                    out,
                                );
                            }
                            let rrow = &right_rows[right_index[idx].1];
                            let r_off = step.right_col_offset;
                            let get_val = |slot: usize| -> SqlVal {
                                if slot < r_off {
                                    lrow.get(slot).copied().unwrap_or(SqlVal::Null)
                                } else {
                                    rrow.get(slot - r_off).copied().unwrap_or(SqlVal::Null)
                                }
                            };
                            if step.on_expr.eval_bool(&get_val) {
                                if next_rows.len() >= SQL_MAX_RESULT_ROWS {
                                    return copy_str(
                                        b"error: query result exceeds row limit (max 4096)\n",
                                        out,
                                    );
                                }
                                let mut combined = Vec::with_capacity(lrow.len() + r_cols);
                                combined.extend_from_slice(lrow);
                                combined.extend_from_slice(rrow);
                                next_rows.push(combined);
                                matched_any = true;
                            }
                            idx += 1;
                        }
                    }
                    if !matched_any && step.kind == JoinKind::Left {
                        if next_rows.len() >= SQL_MAX_RESULT_ROWS {
                            return copy_str(
                                b"error: query result exceeds row limit (max 4096)\n",
                                out,
                            );
                        }
                        let mut combined = Vec::with_capacity(lrow.len() + r_cols);
                        combined.extend_from_slice(lrow);
                        combined.resize(lrow.len() + r_cols, SqlVal::Null);
                        next_rows.push(combined);
                    }
                    li += 1;
                }
            } else {
                // Bounded nested-loop join for non-equi ON expressions.
                let mut li = 0usize;
                while li < rows.len() {
                    let lrow = &rows[li];
                    let mut matched_any = false;
                    let mut ri = 0usize;
                    while ri < right_rows.len() {
                        work_steps += 1;
                        if work_steps > SQL_MAX_JOIN_WORK {
                            return copy_str(
                                b"error: join work limit exceeded (max 262144 comparisons)\n",
                                out,
                            );
                        }
                        let rrow = &right_rows[ri];
                        let r_off = step.right_col_offset;
                        let get_val = |slot: usize| -> SqlVal {
                            if slot < r_off {
                                lrow.get(slot).copied().unwrap_or(SqlVal::Null)
                            } else {
                                rrow.get(slot - r_off).copied().unwrap_or(SqlVal::Null)
                            }
                        };
                        if step.on_expr.eval_bool(&get_val) {
                            if next_rows.len() >= SQL_MAX_RESULT_ROWS {
                                return copy_str(
                                    b"error: query result exceeds row limit (max 4096)\n",
                                    out,
                                );
                            }
                            let mut combined = Vec::with_capacity(lrow.len() + r_cols);
                            combined.extend_from_slice(lrow);
                            combined.extend_from_slice(rrow);
                            next_rows.push(combined);
                            matched_any = true;
                        }
                        ri += 1;
                    }
                    if !matched_any && step.kind == JoinKind::Left {
                        if next_rows.len() >= SQL_MAX_RESULT_ROWS {
                            return copy_str(
                                b"error: query result exceeds row limit (max 4096)\n",
                                out,
                            );
                        }
                        let mut combined = Vec::with_capacity(lrow.len() + r_cols);
                        combined.extend_from_slice(lrow);
                        combined.resize(lrow.len() + r_cols, SqlVal::Null);
                        next_rows.push(combined);
                    }
                    li += 1;
                }
            }

            rows = next_rows;
            ji += 1;
        }

        // Apply post-JOIN WHERE filter.
        if let Some(ref wexpr) = plan.where_expr {
            rows.retain(|row| {
                let get_val = |slot: usize| row.get(slot).copied().unwrap_or(SqlVal::Null);
                wexpr.eval_bool(&get_val)
            });
        }
    }

    // Materialize `(projected_cells, order_key_cells)`.
    let mut result_rows: Vec<(Vec<SqlVal>, Vec<SqlVal>)> = Vec::new();

    if is_grouped {
        let legacy_zero_on_empty =
            plan.group_cols.is_empty() && plan.proj.len() == 1 && plan.having_expr.is_none();
        let mut groups: Vec<(Vec<SqlVal>, Vec<AggState>)> = Vec::new();

        if plan.group_cols.is_empty() {
            let mut states: Vec<AggState> = Vec::with_capacity(plan.aggs.len());
            let mut ai = 0usize;
            while ai < plan.aggs.len() {
                states.push(AggState::new());
                ai += 1;
            }
            let mut ri = 0usize;
            while ri < rows.len() {
                let mut a = 0usize;
                while a < plan.aggs.len() {
                    states[a].feed(plan.aggs[a], &rows[ri]);
                    a += 1;
                }
                ri += 1;
            }
            groups.push((Vec::new(), states));
        } else {
            let mut ri = 0usize;
            while ri < rows.len() {
                let row = &rows[ri];
                let mut key: Vec<SqlVal> = Vec::with_capacity(plan.group_cols.len());
                let mut g = 0usize;
                while g < plan.group_cols.len() {
                    key.push(row.get(plan.group_cols[g]).copied().unwrap_or(SqlVal::Null));
                    g += 1;
                }
                let mut found_g = None;
                let mut gi = 0usize;
                while gi < groups.len() {
                    if vals_slice_eq(&groups[gi].0, &key) {
                        found_g = Some(gi);
                        break;
                    }
                    gi += 1;
                }
                let bucket_idx = if let Some(idx) = found_g {
                    idx
                } else {
                    if groups.len() >= SQL_MAX_GROUPS {
                        return copy_str(
                            b"error: GROUP BY exceeds group limit (max 1024)\n",
                            out,
                        );
                    }
                    let mut states: Vec<AggState> = Vec::with_capacity(plan.aggs.len());
                    let mut ai = 0usize;
                    while ai < plan.aggs.len() {
                        states.push(AggState::new());
                        ai += 1;
                    }
                    let idx = groups.len();
                    groups.push((key, states));
                    idx
                };
                let mut a = 0usize;
                while a < plan.aggs.len() {
                    groups[bucket_idx].1[a].feed(plan.aggs[a], row);
                    a += 1;
                }
                ri += 1;
            }
        }

        // Evaluate HAVING + project each surviving group.
        let mut gi = 0usize;
        while gi < groups.len() {
            let (ref gkeys, ref states) = groups[gi];
            let mut agg_vals: Vec<SqlVal> = Vec::with_capacity(plan.aggs.len());
            let mut ai = 0usize;
            while ai < plan.aggs.len() {
                agg_vals.push(states[ai].finalize(plan.aggs[ai], legacy_zero_on_empty));
                ai += 1;
            }
            if let Some(ref hexpr) = plan.having_expr {
                let gcount = gkeys.len();
                let get_hval = |slot: usize| -> SqlVal {
                    if slot < gcount {
                        gkeys[slot]
                    } else {
                        agg_vals.get(slot - gcount).copied().unwrap_or(SqlVal::Null)
                    }
                };
                if !hexpr.eval_bool(&get_hval) {
                    gi += 1;
                    continue;
                }
            }

            let eval_vref = |vref: ValueRef| -> SqlVal {
                match vref {
                    ValueRef::Agg(ai) => agg_vals.get(ai).copied().unwrap_or(SqlVal::Null),
                    ValueRef::Col(flat) => {
                        let mut k = 0usize;
                        while k < plan.group_cols.len() {
                            if plan.group_cols[k] == flat {
                                return gkeys[k];
                            }
                            k += 1;
                        }
                        SqlVal::Null
                    }
                }
            };

            let mut pvals = Vec::with_capacity(plan.proj.len());
            let mut p = 0usize;
            while p < plan.proj.len() {
                pvals.push(eval_vref(plan.proj[p].source));
                p += 1;
            }
            let mut okeys = Vec::with_capacity(plan.order_keys.len());
            let mut o = 0usize;
            while o < plan.order_keys.len() {
                okeys.push(eval_vref(plan.order_keys[o].source));
                o += 1;
            }
            result_rows.push((pvals, okeys));
            gi += 1;
        }
    } else {
        let mut ri = 0usize;
        while ri < rows.len() {
            let row = &rows[ri];
            let mut pvals = Vec::with_capacity(plan.proj.len());
            let mut p = 0usize;
            while p < plan.proj.len() {
                let v = match plan.proj[p].source {
                    ValueRef::Col(flat) => row.get(flat).copied().unwrap_or(SqlVal::Null),
                    ValueRef::Agg(_) => SqlVal::Null,
                };
                pvals.push(v);
                p += 1;
            }
            let mut okeys = Vec::with_capacity(plan.order_keys.len());
            let mut o = 0usize;
            while o < plan.order_keys.len() {
                let v = match plan.order_keys[o].source {
                    ValueRef::Col(flat) => row.get(flat).copied().unwrap_or(SqlVal::Null),
                    ValueRef::Agg(_) => SqlVal::Null,
                };
                okeys.push(v);
                o += 1;
            }
            result_rows.push((pvals, okeys));
            ri += 1;
        }
    }

    // Apply ORDER BY (multi-column).
    if !plan.order_keys.is_empty() {
        result_rows.sort_by(|a, b| {
            let mut k = 0usize;
            while k < plan.order_keys.len() {
                let ord = a.1[k].cmp_order(&b.1[k]);
                if ord != Ordering::Equal {
                    return if plan.order_keys[k].desc {
                        ord.reverse()
                    } else {
                        ord
                    };
                }
                k += 1;
            }
            Ordering::Equal
        });
    }

    // Apply DISTINCT preserving first-seen order.
    if plan.distinct {
        let mut dedup: Vec<(Vec<SqlVal>, Vec<SqlVal>)> = Vec::with_capacity(result_rows.len());
        let mut i = 0usize;
        while i < result_rows.len() {
            let mut dup = false;
            let mut j = 0usize;
            while j < dedup.len() {
                if vals_slice_eq(&dedup[j].0, &result_rows[i].0) {
                    dup = true;
                    break;
                }
                j += 1;
            }
            if !dup {
                dedup.push(result_rows[i].clone());
            }
            i += 1;
        }
        result_rows = dedup;
    }

    // Emit header + OFFSET/LIMIT slice via non-truncating writer.
    let mut w = OutWriter::new(out);
    write_header(&mut w, &plan.proj);
    let start = plan.offset.min(result_rows.len());
    let avail = result_rows.len() - start;
    let take = plan.limit.map(|l| l.min(avail)).unwrap_or(avail);
    let mut idx = 0usize;
    while idx < take {
        let pvals = &result_rows[start + idx].0;
        let mut pc = 0usize;
        while pc < pvals.len() {
            if pc > 0 {
                w.push_bytes(b"|");
            }
            w.push_val(&pvals[pc]);
            pc += 1;
        }
        w.push_bytes(b"\n");
        idx += 1;
    }
    w.finish_for_owner(owner)
}

fn write_header(w: &mut OutWriter<'_>, proj: &[ProjCol]) {
    let mut c = 0usize;
    while c < proj.len() {
        if c > 0 {
            w.push_bytes(b"|");
        }
        w.push_bytes(&proj[c].header);
        c += 1;
    }
    w.push_bytes(b"\n");
}

fn vals_slice_eq(a: &[SqlVal], b: &[SqlVal]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i].cmp_order(&b[i]) != Ordering::Equal {
            return false;
        }
        i += 1;
    }
    true
}

/// Format an `EXPLAIN <stmt>` execution plan without executing any mutation.
pub(crate) fn exec_explain(db: &SqlDb, owner: u64, rest: &[u8], out: &mut [u8]) -> usize {
    let inner = trim_sql(rest);
    if inner.is_empty() {
        return copy_str(b"error: EXPLAIN requires a SQL statement\n", out);
    }
    let (kw, tail) = next_token(inner);
    if eq_ignore_ascii_case(kw, b"SELECT") {
        let plan = match plan_select(db, tail) {
            Ok(p) => p,
            Err(msg) => return copy_str(msg, out),
        };
        let mut w = OutWriter::new(out);
        w.push_bytes(b"plan|detail\n");

        // Base table scan strategy.
        let base_t = db.table_at(plan.schema.tables[0].table_idx);
        w.push_bytes(b"SCAN|");
        w.push_bytes(base_t.name_bytes());
        w.push_bytes(b" (");
        let idx_col = base_t.indexed_col as usize;
        let hint = if plan.joins.is_empty() && idx_col < base_t.col_count as usize {
            let is_int = base_t.col_at(idx_col).col_type == SqlType::Int;
            plan.where_expr
                .as_ref()
                .and_then(|e| e.extract_index_hint(idx_col, is_int))
        } else {
            None
        };
        match hint {
            Some(IndexHint::IntRange { .. } | IndexHint::IntBetween { .. }) => {
                w.push_bytes(b"index=");
                w.push_bytes(base_t.index_name_bytes());
                w.push_bytes(b" btree");
            }
            Some(IndexHint::EqHash { .. }) => {
                w.push_bytes(b"index=");
                w.push_bytes(base_t.index_name_bytes());
                w.push_bytes(b" hash");
            }
            None => w.push_bytes(b"full-scan"),
        }
        w.push_bytes(b", rows=");
        w.push_u64(base_t.row_count() as u64);
        w.push_bytes(b")\n");

        let mut ji = 0usize;
        while ji < plan.joins.len() {
            let step = &plan.joins[ji];
            let rt = db.table_at(step.right_table_idx);
            w.push_bytes(b"JOIN|");
            match step.kind {
                JoinKind::Inner => w.push_bytes(b"INNER "),
                JoinKind::Left => w.push_bytes(b"LEFT "),
            }
            w.push_bytes(rt.name_bytes());
            if step.equi_pair.is_some() {
                w.push_bytes(b" (hash-equi)\n");
            } else {
                w.push_bytes(b" (nested-loop)\n");
            }
            ji += 1;
        }
        if plan.where_expr.is_some() {
            w.push_bytes(b"FILTER|WHERE\n");
        }
        if !plan.group_cols.is_empty() || !plan.aggs.is_empty() {
            w.push_bytes(b"GROUP|keys=");
            w.push_u64(plan.group_cols.len() as u64);
            w.push_bytes(b" aggs=");
            w.push_u64(plan.aggs.len() as u64);
            if plan.having_expr.is_some() {
                w.push_bytes(b" HAVING");
            }
            w.push_bytes(b"\n");
        }
        if plan.distinct {
            w.push_bytes(b"DISTINCT|enabled\n");
        }
        if !plan.order_keys.is_empty() {
            w.push_bytes(b"SORT|keys=");
            w.push_u64(plan.order_keys.len() as u64);
            w.push_bytes(b"\n");
        }
        if plan.limit.is_some() || plan.offset > 0 {
            w.push_bytes(b"LIMIT|limit=");
            match plan.limit {
                Some(l) => w.push_u64(l as u64),
                None => w.push_bytes(b"all"),
            }
            w.push_bytes(b" offset=");
            w.push_u64(plan.offset as u64);
            w.push_bytes(b"\n");
        }
        return w.finish_for_owner(owner);
    }

    if eq_ignore_ascii_case(kw, b"UPDATE") {
        let (tname, _) = next_token(tail);
        let Some(t_idx) = db.find_table(tname) else {
            return copy_str(b"error: table not found\n", out);
        };
        let mut w = OutWriter::new(out);
        w.push_bytes(b"plan|detail\nMODIFY|UPDATE ");
        w.push_bytes(db.table_at(t_idx).name_bytes());
        w.push_bytes(b"\n");
        return w.finish_for_owner(owner);
    }

    if eq_ignore_ascii_case(kw, b"DELETE") {
        let (kw_from, after_from) = next_token(tail);
        if !eq_ignore_ascii_case(kw_from, b"FROM") {
            return copy_str(b"error: expected DELETE FROM <table> [WHERE ...]\n", out);
        }
        let (tname, _) = next_token(after_from);
        let Some(t_idx) = db.find_table(tname) else {
            return copy_str(b"error: table not found\n", out);
        };
        let mut w = OutWriter::new(out);
        w.push_bytes(b"plan|detail\nMODIFY|DELETE ");
        w.push_bytes(db.table_at(t_idx).name_bytes());
        w.push_bytes(b"\n");
        return w.finish_for_owner(owner);
    }

    if eq_ignore_ascii_case(kw, b"INSERT") || eq_ignore_ascii_case(kw, b"REPLACE") {
        let mut w = OutWriter::new(out);
        w.push_bytes(b"plan|detail\nMODIFY|");
        if eq_ignore_ascii_case(kw, b"REPLACE") {
            w.push_bytes(b"REPLACE\n");
        } else {
            w.push_bytes(b"INSERT\n");
        }
        return w.finish_for_owner(owner);
    }

    copy_str(b"error: EXPLAIN supports SELECT, INSERT, UPDATE, DELETE\n", out)
}

/// Silence unused import lint on `CmpOp` if not directly matched inside `sql_plan`.
const _: fn(CmpOp) = |_| {};
