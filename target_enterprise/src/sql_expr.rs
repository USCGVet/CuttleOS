//! Bounded SQL expression lexer, recursive-descent parser, and three-valued (`NULL`) evaluator.
//!
//! Used by [`crate::sql`] and [`crate::sql_plan`] for `WHERE`, `JOIN ... ON`, and `HAVING`
//! predicates. All limits are enforced strictly with explicit errors — never silent truncation:
//! - Expression nesting depth: [`crate::sql::SQL_MAX_EXPR_DEPTH`] (`16`)
//! - `IN (...)` item count: [`crate::sql::SQL_MAX_IN_LIST`] (`64`)
//! - Identifier length: [`crate::sql::SQL_IDENT_LEN`] (`16`)
//! - Text literal length: [`crate::sql::SQL_TEXT_LEN`] (`24`)
//! - Token budget per expression: [`SQL_MAX_EXPR_TOKENS`] (`256`)

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::sql::{
    eq_ignore_ascii_case, hash_sql_val, parse_hex_nibble, parse_i64, CmpOp, SqlType, SqlVal,
    SQL_IDENT_LEN, SQL_MAX_EXPR_DEPTH, SQL_MAX_IN_LIST, SQL_TEXT_LEN,
};

/// Maximum number of lexical tokens permitted in a single SQL expression.
pub(crate) const SQL_MAX_EXPR_TOKENS: usize = 256;

/// Aggregate function specification recognized in `SELECT`, `HAVING`, and `ORDER BY`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum AggFn {
    /// `COUNT(*)` — counts all rows in the group (including `NULL` cells).
    CountStar,
    /// `COUNT(<col>)` — counts non-`NULL` cells in `<col>`.
    CountCol,
    /// `SUM(<col>)` — sums non-`NULL` integer cells in `<col>`.
    Sum,
    /// `MIN(<col>)` — minimum non-`NULL` cell in `<col>`.
    Min,
    /// `MAX(<col>)` — maximum non-`NULL` cell in `<col>`.
    Max,
    /// `AVG(<col>)` — integer average of non-`NULL` integer cells in `<col>`.
    Avg,
}

/// Parsed aggregate call reference passed to [`ExprResolver::resolve_agg`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct AggCallRef<'a> {
    /// Aggregate function kind.
    pub func: AggFn,
    /// Optional table/alias qualifier for the argument column (`None` for `COUNT(*)`).
    pub table: Option<&'a [u8]>,
    /// Argument column name (`None` for `COUNT(*)`).
    pub col: Option<&'a [u8]>,
}

/// Structured error produced while tokenizing or parsing a SQL expression.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExprError {
    /// General syntax error, malformed literal, integer overflow, or SQLi tautology rejection.
    Malformed,
    /// Expression exceeded [`SQL_MAX_EXPR_DEPTH`] nested parentheses / `NOT` / operators.
    NestingTooDeep,
    /// `IN (...)` list exceeded [`SQL_MAX_IN_LIST`] literals.
    InListTooLarge,
    /// Expression exceeded [`SQL_MAX_EXPR_TOKENS`] tokens.
    TooComplex,
    /// Identifier exceeded [`SQL_IDENT_LEN`] bytes.
    IdentTooLong,
    /// `TEXT` or `X'...'` literal exceeded [`SQL_TEXT_LEN`] bytes.
    LiteralTooLong,
    /// Referenced table or column does not exist in scope.
    UnknownColumn,
    /// Unqualified column name matched multiple joined tables.
    AmbiguousColumn,
    /// Literal or column comparison violated column type compatibility.
    TypeMismatch,
    /// Aggregate expression appeared in a clause where aggregates are disallowed (e.g. `WHERE`).
    AggregateNotAllowed,
}

impl ExprError {
    /// Format a clear, non-truncating user-facing error message for a `WHERE` clause.
    pub(crate) const fn where_msg(self) -> &'static [u8] {
        match self {
            ExprError::NestingTooDeep => {
                b"error: expression nesting exceeds maximum depth (max 16)\n"
            }
            ExprError::InListTooLarge => b"error: IN list exceeds maximum items (max 64)\n",
            ExprError::TooComplex => b"error: expression exceeds maximum complexity\n",
            ExprError::IdentTooLong => b"error: identifier exceeds maximum length (max 16)\n",
            ExprError::LiteralTooLong => b"error: text literal exceeds maximum length (max 24)\n",
            ExprError::AmbiguousColumn => {
                b"error: ambiguous column name (qualify with table.col)\n"
            }
            ExprError::AggregateNotAllowed => b"error: aggregate not allowed in WHERE clause\n",
            ExprError::Malformed | ExprError::UnknownColumn | ExprError::TypeMismatch => {
                b"error: malformed WHERE condition\n"
            }
        }
    }

    /// Format a clear user-facing error message for a `HAVING` or `JOIN ON` clause.
    pub(crate) const fn clause_msg(self, clause_is_having: bool) -> &'static [u8] {
        match self {
            ExprError::NestingTooDeep => {
                b"error: expression nesting exceeds maximum depth (max 16)\n"
            }
            ExprError::InListTooLarge => b"error: IN list exceeds maximum items (max 64)\n",
            ExprError::TooComplex => b"error: expression exceeds maximum complexity\n",
            ExprError::IdentTooLong => b"error: identifier exceeds maximum length (max 16)\n",
            ExprError::LiteralTooLong => b"error: text literal exceeds maximum length (max 24)\n",
            ExprError::AmbiguousColumn => {
                b"error: ambiguous column name (qualify with table.col)\n"
            }
            ExprError::AggregateNotAllowed => b"error: aggregate not allowed in ON clause\n",
            ExprError::UnknownColumn => {
                if clause_is_having {
                    b"error: unknown column in HAVING clause\n"
                } else {
                    b"error: unknown column in JOIN ON clause\n"
                }
            }
            ExprError::TypeMismatch => {
                if clause_is_having {
                    b"error: type mismatch in HAVING clause\n"
                } else {
                    b"error: type mismatch in JOIN ON clause\n"
                }
            }
            ExprError::Malformed => {
                if clause_is_having {
                    b"error: malformed HAVING condition\n"
                } else {
                    b"error: malformed JOIN ON condition\n"
                }
            }
        }
    }
}

/// Column and aggregate resolver injected into [`parse_expr`].
pub(crate) trait ExprResolver {
    /// Resolve an optional table/alias qualifier plus column name to `(slot_idx, col_type)`.
    fn resolve_col(
        &self,
        table: Option<&[u8]>,
        col: &[u8],
    ) -> Result<(usize, SqlType), ExprError>;

    /// Resolve an aggregate call in `HAVING` to `(slot_idx, result_type)`.
    fn resolve_agg(&mut self, call: AggCallRef<'_>) -> Result<(usize, SqlType), ExprError> {
        let _ = call;
        Err(ExprError::AggregateNotAllowed)
    }
}

/// Compiled boolean predicate AST with explicit precedence and three-valued SQL `NULL` logic.
#[derive(Clone, Debug)]
pub(crate) enum Expr {
    /// Logical disjunction (`a OR b`).
    Or(Box<Expr>, Box<Expr>),
    /// Logical conjunction (`a AND b`).
    And(Box<Expr>, Box<Expr>),
    /// Logical negation (`NOT a`).
    Not(Box<Expr>),
    /// Column compared against a literal (`col <op> lit`).
    CmpColLit {
        /// Virtual column slot index.
        col: usize,
        /// Relational comparison operator.
        op: CmpOp,
        /// Right-hand literal value (may be [`SqlVal::Null`]).
        lit: SqlVal,
    },
    /// Column compared against another column (`left <op> right`).
    CmpColCol {
        /// Left-hand virtual column slot index.
        left: usize,
        /// Relational comparison operator.
        op: CmpOp,
        /// Right-hand virtual column slot index.
        right: usize,
    },
    /// `col IS NULL` (`negated == false`) or `col IS NOT NULL` (`negated == true`).
    IsNull {
        /// Virtual column slot index.
        col: usize,
        /// `true` for `IS NOT NULL`, `false` for `IS NULL`.
        negated: bool,
    },
    /// `col [NOT] IN (v1, v2, ...)`.
    InList {
        /// Virtual column slot index.
        col: usize,
        /// `true` for `NOT IN`, `false` for `IN`.
        negated: bool,
        /// Bounded list of literals (`1..=SQL_MAX_IN_LIST`).
        list: Vec<SqlVal>,
    },
    /// `col [NOT] BETWEEN lo AND hi`.
    Between {
        /// Virtual column slot index.
        col: usize,
        /// `true` for `NOT BETWEEN`, `false` for `BETWEEN`.
        negated: bool,
        /// Lower bound (inclusive).
        lo: SqlVal,
        /// Upper bound (inclusive).
        hi: SqlVal,
    },
    /// `col [NOT] LIKE pat`.
    Like {
        /// Virtual column slot index.
        col: usize,
        /// `true` for `NOT LIKE`, `false` for `LIKE`.
        negated: bool,
        /// Pattern literal (`TEXT` or `NULL`).
        pat: SqlVal,
    },
}

/// Index-acceleration hint extracted from top-level `AND` conjuncts of a [`Expr`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IndexHint {
    /// Exact equality on an indexed column (usable by both hash and B+Tree indexes).
    EqHash {
        /// 64-bit FNV-1a fingerprint of the target value.
        hash: u64,
    },
    /// Single-sided or exact B+Tree `INT` comparison (`=`, `<`, `<=`, `>`, `>=`).
    IntRange {
        /// Comparison operator.
        op: CmpOp,
        /// Target integer value.
        val: i64,
    },
    /// Closed `INT` range `lo <= col <= hi` from `BETWEEN` or paired comparisons.
    IntBetween {
        /// Inclusive lower bound.
        lo: i64,
        /// Inclusive upper bound.
        hi: i64,
    },
}

impl Expr {
    /// Evaluate `self` under SQL three-valued logic (`Some(true)`, `Some(false)`, `None` = `UNKNOWN`).
    pub(crate) fn eval_3vl<F>(&self, get_val: &F) -> Option<bool>
    where
        F: Fn(usize) -> SqlVal,
    {
        match self {
            Expr::Or(a, b) => match (a.eval_3vl(get_val), b.eval_3vl(get_val)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
            Expr::And(a, b) => match (a.eval_3vl(get_val), b.eval_3vl(get_val)) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            Expr::Not(inner) => inner.eval_3vl(get_val).map(|b| !b),
            Expr::CmpColLit { col, op, lit } => get_val(*col).compare_3vl(*op, lit),
            Expr::CmpColCol { left, op, right } => {
                let lv = get_val(*left);
                let rv = get_val(*right);
                lv.compare_3vl(*op, &rv)
            }
            Expr::IsNull { col, negated } => {
                let is_null = matches!(get_val(*col), SqlVal::Null);
                Some(if *negated { !is_null } else { is_null })
            }
            Expr::InList { col, negated, list } => {
                let lv = get_val(*col);
                if matches!(lv, SqlVal::Null) {
                    return None;
                }
                let mut saw_null = false;
                let mut matched = false;
                let mut i = 0usize;
                while i < list.len() {
                    if matches!(list[i], SqlVal::Null) {
                        saw_null = true;
                    } else if lv.compare(CmpOp::Eq, &list[i]) {
                        matched = true;
                        break;
                    }
                    i += 1;
                }
                if matched {
                    Some(!*negated)
                } else if saw_null {
                    None
                } else {
                    Some(*negated)
                }
            }
            Expr::Between {
                col,
                negated,
                lo,
                hi,
            } => {
                let lv = get_val(*col);
                let ge = lv.compare_3vl(CmpOp::Ge, lo);
                let le = lv.compare_3vl(CmpOp::Le, hi);
                let between = match (ge, le) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                };
                if *negated {
                    between.map(|b| !b)
                } else {
                    between
                }
            }
            Expr::Like { col, negated, pat } => {
                let lv = get_val(*col);
                if matches!(lv, SqlVal::Null) || matches!(pat, SqlVal::Null) {
                    return None;
                }
                let m = lv.compare(CmpOp::Like, pat);
                Some(if *negated { !m } else { m })
            }
        }
    }

    /// Evaluate `self` as a top-level filter (`true` iff three-valued result is `Some(true)`).
    #[inline]
    pub(crate) fn eval_bool<F>(&self, get_val: &F) -> bool
    where
        F: Fn(usize) -> SqlVal,
    {
        self.eval_3vl(get_val) == Some(true)
    }

    /// Extract a top-level index hint for `indexed_col` (conjunctive predicates only).
    pub(crate) fn extract_index_hint(&self, indexed_col: usize, is_int: bool) -> Option<IndexHint> {
        match self {
            Expr::And(a, b) => {
                if let Some(h) = a.extract_index_hint(indexed_col, is_int) {
                    return Some(h);
                }
                b.extract_index_hint(indexed_col, is_int)
            }
            Expr::CmpColLit { col, op, lit } if *col == indexed_col => match (is_int, op, lit) {
                (true, CmpOp::Eq | CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge, SqlVal::Int(v)) => {
                    Some(IndexHint::IntRange { op: *op, val: *v })
                }
                (false, CmpOp::Eq, v) if !matches!(v, SqlVal::Null) => {
                    Some(IndexHint::EqHash {
                        hash: hash_sql_val(v),
                    })
                }
                _ => None,
            },
            Expr::Between {
                col,
                negated: false,
                lo: SqlVal::Int(lo),
                hi: SqlVal::Int(hi),
            } if *col == indexed_col && is_int => Some(IndexHint::IntBetween { lo: *lo, hi: *hi }),
            _ => None,
        }
    }

    /// Extract an equi-join pair `(left_slot, right_slot)` from top-level `AND` conjuncts where
    /// one slot is `< right_base` (already-joined tables) and the other is `>= right_base`
    /// (newly joined right table).
    pub(crate) fn extract_equi_join_pair(&self, right_base: usize) -> Option<(usize, usize)> {
        match self {
            Expr::And(a, b) => a
                .extract_equi_join_pair(right_base)
                .or_else(|| b.extract_equi_join_pair(right_base)),
            Expr::CmpColCol {
                left,
                op: CmpOp::Eq,
                right,
            } => {
                if *left < right_base && *right >= right_base {
                    Some((*left, *right))
                } else if *right < right_base && *left >= right_base {
                    Some((*right, *left))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

/// Lexical token produced by [`tokenize_expr`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a [u8]),
    Int(i64),
    Text(SqlVal),
    Null,
    And,
    Or,
    Not,
    In,
    Between,
    Is,
    Like,
    LParen,
    RParen,
    Comma,
    Dot,
    Star,
    Cmp(CmpOp),
}

fn tokenize_expr(raw: &[u8]) -> Result<Vec<Tok<'_>>, ExprError> {
    let mut toks: Vec<Tok<'_>> = Vec::new();
    let mut i = 0usize;
    let n = raw.len();

    while i < n {
        let b = raw[i];
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            i += 1;
            continue;
        }
        if toks.len() >= SQL_MAX_EXPR_TOKENS {
            return Err(ExprError::TooComplex);
        }
        match b {
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            b'.' => {
                toks.push(Tok::Dot);
                i += 1;
            }
            b'*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            b'=' => {
                toks.push(Tok::Cmp(CmpOp::Eq));
                i += 1;
            }
            b'!' => {
                if i + 1 < n && raw[i + 1] == b'=' {
                    toks.push(Tok::Cmp(CmpOp::Ne));
                    i += 2;
                } else {
                    return Err(ExprError::Malformed);
                }
            }
            b'<' => {
                if i + 1 < n && raw[i + 1] == b'=' {
                    toks.push(Tok::Cmp(CmpOp::Le));
                    i += 2;
                } else if i + 1 < n && raw[i + 1] == b'>' {
                    toks.push(Tok::Cmp(CmpOp::Ne));
                    i += 2;
                } else {
                    toks.push(Tok::Cmp(CmpOp::Lt));
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < n && raw[i + 1] == b'=' {
                    toks.push(Tok::Cmp(CmpOp::Ge));
                    i += 2;
                } else {
                    toks.push(Tok::Cmp(CmpOp::Gt));
                    i += 1;
                }
            }
            b'\'' | b'"' => {
                let q = b;
                i += 1;
                let mut decoded = [0u8; SQL_TEXT_LEN];
                let mut dlen = 0usize;
                let mut closed = false;
                while i < n {
                    if raw[i] == q {
                        if i + 1 < n && raw[i + 1] == q {
                            if dlen >= SQL_TEXT_LEN {
                                return Err(ExprError::LiteralTooLong);
                            }
                            decoded[dlen] = q;
                            dlen += 1;
                            i += 2;
                            continue;
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    if dlen >= SQL_TEXT_LEN {
                        return Err(ExprError::LiteralTooLong);
                    }
                    decoded[dlen] = raw[i];
                    dlen += 1;
                    i += 1;
                }
                if !closed {
                    return Err(ExprError::Malformed);
                }
                let Some(val) = SqlVal::try_from_text(&decoded[..dlen]) else {
                    return Err(ExprError::LiteralTooLong);
                };
                toks.push(Tok::Text(val));
            }
            b'X' | b'x' if i + 1 < n && raw[i + 1] == b'\'' => {
                i += 2;
                let start = i;
                while i < n && raw[i] != b'\'' {
                    i += 1;
                }
                if i >= n {
                    return Err(ExprError::Malformed);
                }
                let hex = &raw[start..i];
                i += 1;
                if !hex.len().is_multiple_of(2) {
                    return Err(ExprError::Malformed);
                }
                if hex.len() > SQL_TEXT_LEN * 2 {
                    return Err(ExprError::LiteralTooLong);
                }
                let mut decoded = [0u8; SQL_TEXT_LEN];
                let mut out_len = 0usize;
                let mut hi_idx = 0usize;
                while hi_idx < hex.len() {
                    let Some(hi) = parse_hex_nibble(hex[hi_idx]) else {
                        return Err(ExprError::Malformed);
                    };
                    let Some(lo) = parse_hex_nibble(hex[hi_idx + 1]) else {
                        return Err(ExprError::Malformed);
                    };
                    decoded[out_len] = (hi << 4) | lo;
                    out_len += 1;
                    hi_idx += 2;
                }
                let Some(val) = SqlVal::try_from_text(&decoded[..out_len]) else {
                    return Err(ExprError::LiteralTooLong);
                };
                toks.push(Tok::Text(val));
            }
            b'-' | b'+' => {
                if i + 1 >= n || !raw[i + 1].is_ascii_digit() {
                    return Err(ExprError::Malformed);
                }
                let start = i;
                i += 1;
                while i < n && raw[i].is_ascii_digit() {
                    i += 1;
                }
                if i < n && (raw[i].is_ascii_alphabetic() || raw[i] == b'_') {
                    return Err(ExprError::Malformed);
                }
                let Some(v) = parse_i64(&raw[start..i]) else {
                    return Err(ExprError::Malformed);
                };
                toks.push(Tok::Int(v));
            }
            b'0'..=b'9' => {
                let start = i;
                while i < n && raw[i].is_ascii_digit() {
                    i += 1;
                }
                if i < n && (raw[i].is_ascii_alphabetic() || raw[i] == b'_') {
                    return Err(ExprError::Malformed);
                }
                let Some(v) = parse_i64(&raw[start..i]) else {
                    return Err(ExprError::Malformed);
                };
                toks.push(Tok::Int(v));
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < n && (raw[i].is_ascii_alphanumeric() || raw[i] == b'_') {
                    i += 1;
                }
                let word = &raw[start..i];
                if eq_ignore_ascii_case(word, b"AND") {
                    toks.push(Tok::And);
                } else if eq_ignore_ascii_case(word, b"OR") {
                    toks.push(Tok::Or);
                } else if eq_ignore_ascii_case(word, b"NOT") {
                    toks.push(Tok::Not);
                } else if eq_ignore_ascii_case(word, b"IN") {
                    toks.push(Tok::In);
                } else if eq_ignore_ascii_case(word, b"BETWEEN") {
                    toks.push(Tok::Between);
                } else if eq_ignore_ascii_case(word, b"IS") {
                    toks.push(Tok::Is);
                } else if eq_ignore_ascii_case(word, b"NULL") {
                    toks.push(Tok::Null);
                } else if eq_ignore_ascii_case(word, b"LIKE") {
                    toks.push(Tok::Like);
                } else {
                    if word.len() > SQL_IDENT_LEN {
                        return Err(ExprError::IdentTooLong);
                    }
                    toks.push(Tok::Ident(word));
                }
            }
            _ => return Err(ExprError::Malformed),
        }
    }

    Ok(toks)
}

struct Parser<'a, R: ExprResolver> {
    toks: Vec<Tok<'a>>,
    pos: usize,
    resolver: &'a mut R,
}

impl<'a, R: ExprResolver> Parser<'a, R> {
    fn peek(&self) -> Option<Tok<'a>> {
        self.toks.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<Tok<'a>> {
        self.toks.get(self.pos.saturating_add(offset)).copied()
    }

    fn bump(&mut self) -> Option<Tok<'a>> {
        let t = self.peek()?;
        self.pos += 1;
        Some(t)
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr, ExprError> {
        if depth > SQL_MAX_EXPR_DEPTH {
            return Err(ExprError::NestingTooDeep);
        }
        let mut lhs = self.parse_and(depth)?;
        while self.peek() == Some(Tok::Or) {
            self.bump();
            let rhs = self.parse_and(depth)?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, ExprError> {
        if depth > SQL_MAX_EXPR_DEPTH {
            return Err(ExprError::NestingTooDeep);
        }
        let mut lhs = self.parse_not(depth)?;
        while self.peek() == Some(Tok::And) {
            self.bump();
            let rhs = self.parse_not(depth)?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self, depth: usize) -> Result<Expr, ExprError> {
        if depth > SQL_MAX_EXPR_DEPTH {
            return Err(ExprError::NestingTooDeep);
        }
        if self.peek() == Some(Tok::Not) {
            self.bump();
            let inner = self.parse_not(depth + 1)?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, ExprError> {
        if depth > SQL_MAX_EXPR_DEPTH {
            return Err(ExprError::NestingTooDeep);
        }
        if self.peek() == Some(Tok::LParen) {
            self.bump();
            let inner = self.parse_or(depth + 1)?;
            if self.bump() != Some(Tok::RParen) {
                return Err(ExprError::Malformed);
            }
            return Ok(inner);
        }
        self.parse_predicate()
    }

    fn parse_col_or_agg(&mut self) -> Result<(usize, SqlType), ExprError> {
        let Some(Tok::Ident(first)) = self.bump() else {
            return Err(ExprError::Malformed);
        };
        // Check for aggregate call `FUNC(...)` (used in HAVING).
        if self.peek() == Some(Tok::LParen) {
            let func = if eq_ignore_ascii_case(first, b"COUNT") {
                None
            } else if eq_ignore_ascii_case(first, b"SUM") {
                Some(AggFn::Sum)
            } else if eq_ignore_ascii_case(first, b"MIN") {
                Some(AggFn::Min)
            } else if eq_ignore_ascii_case(first, b"MAX") {
                Some(AggFn::Max)
            } else if eq_ignore_ascii_case(first, b"AVG") {
                Some(AggFn::Avg)
            } else {
                return Err(ExprError::Malformed);
            };
            self.bump(); // consume '('
            let call = if self.peek() == Some(Tok::Star) {
                if func.is_some() {
                    return Err(ExprError::Malformed);
                }
                self.bump();
                if self.bump() != Some(Tok::RParen) {
                    return Err(ExprError::Malformed);
                }
                AggCallRef {
                    func: AggFn::CountStar,
                    table: None,
                    col: None,
                }
            } else {
                let (tbl, col) = self.parse_col_name_pair()?;
                if self.bump() != Some(Tok::RParen) {
                    return Err(ExprError::Malformed);
                }
                AggCallRef {
                    func: func.unwrap_or(AggFn::CountCol),
                    table: tbl,
                    col: Some(col),
                }
            };
            return self.resolver.resolve_agg(call);
        }

        // Qualified `table.col` or unqualified `col`.
        if self.peek() == Some(Tok::Dot) {
            self.bump();
            let Some(Tok::Ident(col)) = self.bump() else {
                return Err(ExprError::Malformed);
            };
            self.resolver.resolve_col(Some(first), col)
        } else {
            self.resolver.resolve_col(None, first)
        }
    }

    fn parse_col_name_pair(&mut self) -> Result<(Option<&'a [u8]>, &'a [u8]), ExprError> {
        let Some(Tok::Ident(first)) = self.bump() else {
            return Err(ExprError::Malformed);
        };
        if self.peek() == Some(Tok::Dot) {
            self.bump();
            let Some(Tok::Ident(col)) = self.bump() else {
                return Err(ExprError::Malformed);
            };
            Ok((Some(first), col))
        } else {
            Ok((None, first))
        }
    }

    fn parse_typed_literal(&mut self, expected: SqlType) -> Result<SqlVal, ExprError> {
        match self.bump() {
            Some(Tok::Null) => Ok(SqlVal::Null),
            Some(Tok::Int(v)) => {
                if expected == SqlType::Int {
                    Ok(SqlVal::Int(v))
                } else {
                    Err(ExprError::TypeMismatch)
                }
            }
            Some(Tok::Text(val)) => {
                if expected == SqlType::Text {
                    Ok(val)
                } else {
                    Err(ExprError::TypeMismatch)
                }
            }
            _ => Err(ExprError::Malformed),
        }
    }

    fn parse_predicate(&mut self) -> Result<Expr, ExprError> {
        // Security invariant: LHS MUST be a column (or HAVING aggregate), never a literal
        // (rejects tautological SQLi patterns like `'1' = '1'` or `1 = 1`).
        let (lhs_col, lhs_type) = self.parse_col_or_agg()?;

        // `IS [NOT] NULL`
        if self.peek() == Some(Tok::Is) {
            self.bump();
            let negated = if self.peek() == Some(Tok::Not) {
                self.bump();
                true
            } else {
                false
            };
            if self.bump() != Some(Tok::Null) {
                return Err(ExprError::Malformed);
            }
            return Ok(Expr::IsNull {
                col: lhs_col,
                negated,
            });
        }

        // Optional infix `NOT` before `IN`, `BETWEEN`, `LIKE`.
        let infix_not = if self.peek() == Some(Tok::Not) {
            self.bump();
            true
        } else {
            false
        };

        if self.peek() == Some(Tok::In) {
            self.bump();
            if self.bump() != Some(Tok::LParen) {
                return Err(ExprError::Malformed);
            }
            let mut list: Vec<SqlVal> = Vec::new();
            if self.peek() == Some(Tok::RParen) {
                return Err(ExprError::Malformed);
            }
            loop {
                if list.len() >= SQL_MAX_IN_LIST {
                    return Err(ExprError::InListTooLarge);
                }
                let val = self.parse_typed_literal(lhs_type)?;
                list.push(val);
                match self.peek() {
                    Some(Tok::Comma) => {
                        self.bump();
                        if self.peek() == Some(Tok::RParen) {
                            return Err(ExprError::Malformed);
                        }
                    }
                    Some(Tok::RParen) => {
                        self.bump();
                        break;
                    }
                    _ => return Err(ExprError::Malformed),
                }
            }
            return Ok(Expr::InList {
                col: lhs_col,
                negated: infix_not,
                list,
            });
        }

        if self.peek() == Some(Tok::Between) {
            self.bump();
            let lo = self.parse_typed_literal(lhs_type)?;
            if self.bump() != Some(Tok::And) {
                return Err(ExprError::Malformed);
            }
            let hi = self.parse_typed_literal(lhs_type)?;
            return Ok(Expr::Between {
                col: lhs_col,
                negated: infix_not,
                lo,
                hi,
            });
        }

        if self.peek() == Some(Tok::Like) {
            self.bump();
            if lhs_type != SqlType::Text {
                return Err(ExprError::TypeMismatch);
            }
            let pat = self.parse_typed_literal(SqlType::Text)?;
            return Ok(Expr::Like {
                col: lhs_col,
                negated: infix_not,
                pat,
            });
        }

        if infix_not {
            return Err(ExprError::Malformed);
        }

        let Some(Tok::Cmp(op)) = self.bump() else {
            return Err(ExprError::Malformed);
        };

        // RHS may be another column reference (`t1.a = t2.b`) or a typed literal (including `NULL`).
        if matches!(self.peek(), Some(Tok::Ident(_))) {
            // Look ahead: ensure it's a column/agg reference, not trailing garbage.
            let _ = self.peek_at(1);
            let (rhs_col, rhs_type) = self.parse_col_or_agg()?;
            if rhs_type != lhs_type {
                return Err(ExprError::TypeMismatch);
            }
            Ok(Expr::CmpColCol {
                left: lhs_col,
                op,
                right: rhs_col,
            })
        } else {
            let lit = self.parse_typed_literal(lhs_type)?;
            Ok(Expr::CmpColLit {
                col: lhs_col,
                op,
                lit,
            })
        }
    }
}

/// Parse a complete SQL boolean expression (`WHERE`, `JOIN ON`, or `HAVING`) using `resolver`.
///
/// Rejects empty expressions, trailing unparsed tokens, excessive depth (`> SQL_MAX_EXPR_DEPTH`),
/// oversized `IN` lists (`> SQL_MAX_IN_LIST`), and oversized identifiers or literals.
pub(crate) fn parse_expr<R: ExprResolver>(raw: &[u8], resolver: &mut R) -> Result<Expr, ExprError> {
    let toks = tokenize_expr(raw)?;
    if toks.is_empty() {
        return Err(ExprError::Malformed);
    }
    let mut parser = Parser {
        toks,
        pos: 0,
        resolver,
    };
    let expr = parser.parse_or(0)?;
    if parser.pos != parser.toks.len() {
        return Err(ExprError::Malformed);
    }
    Ok(expr)
}
