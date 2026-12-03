//! The expression language of a job's `if:`:
//!
//! ```text
//! branch == 'main' && event != 'pull_request'
//! failure() || startsWith(branch, 'release/')
//! ```
//!
//! Values are strings, booleans and null; numbers are read as strings. Operators: `==`, `!=`,
//! `&&`, `||`, `!` and parentheses. Variables: `branch`, `event`, `commit`, `pull_request`,
//! `repo`, `run`. Functions: `success()`, `failure()`, `always()`, `cancelled()`,
//! `startsWith(a, b)`, `endsWith(a, b)`, `contains(a, b)` and `matches(a, glob)`.
//!
//! An expression that calls none of the status functions only runs after its needs succeeded,
//! as if it were `success() && (…)`.

use std::collections::HashMap;

pub const VARIABLES: [&str; 6] = ["branch", "event", "commit", "pull_request", "repo", "run"];
const STATUS_FUNCTIONS: [&str; 4] = ["success", "failure", "always", "cancelled"];
const MAX_LEN: usize = 1000;
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Bool(bool),
    Null,
}

impl Value {
    fn truthy(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::Str(s) => !s.is_empty(),
            Value::Null => false,
        }
    }

    fn text(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Null => String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Lit(Value),
    Var(String),
    Call(String, Vec<Expr>),
    Not(Box<Expr>),
    Eq(Box<Expr>, Box<Expr>, bool),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

/// A parsed condition.
#[derive(Debug, Clone, PartialEq)]
pub struct Condition {
    expr: Expr,
    /// Whether it calls a status function; if not, it also requires the needs to have succeeded.
    checks_status: bool,
}

/// What a condition is evaluated against.
#[derive(Debug, Default)]
pub struct Context {
    pub vars: HashMap<&'static str, Value>,
    /// Every job this one needs succeeded.
    pub needs_succeeded: bool,
    /// A job this one depends on, directly or not, failed.
    pub upstream_failed: bool,
    pub cancelled: bool,
}

impl Condition {
    pub fn eval(&self, cx: &Context) -> bool {
        if cx.cancelled && !self.checks_status {
            return false;
        }
        let v = eval(&self.expr, cx).truthy();
        if self.checks_status {
            v
        } else {
            cx.needs_succeeded && v
        }
    }
}

fn eval(e: &Expr, cx: &Context) -> Value {
    match e {
        Expr::Lit(v) => v.clone(),
        Expr::Var(name) => cx.vars.get(name.as_str()).cloned().unwrap_or(Value::Null),
        Expr::Not(e) => Value::Bool(!eval(e, cx).truthy()),
        Expr::Eq(a, b, want) => {
            let (a, b) = (eval(a, cx), eval(b, cx));
            let same = match (&a, &b) {
                (Value::Null, Value::Null) => true,
                (Value::Null, _) | (_, Value::Null) => false,
                _ => a.text() == b.text(),
            };
            Value::Bool(same == *want)
        }
        Expr::And(a, b) => Value::Bool(eval(a, cx).truthy() && eval(b, cx).truthy()),
        Expr::Or(a, b) => Value::Bool(eval(a, cx).truthy() || eval(b, cx).truthy()),
        Expr::Call(f, args) => {
            let args: Vec<String> = args.iter().map(|a| eval(a, cx).text()).collect();
            Value::Bool(match f.as_str() {
                "success" => cx.needs_succeeded && !cx.cancelled,
                "failure" => cx.upstream_failed && !cx.cancelled,
                "always" => true,
                "cancelled" => cx.cancelled,
                "startsWith" => args[0].starts_with(&args[1]),
                "endsWith" => args[0].ends_with(&args[1]),
                "contains" => args[0].contains(&args[1]),
                "matches" => super::glob_match(&args[1], &args[0]),
                _ => false,
            })
        }
    }
}

fn arity(f: &str) -> Option<usize> {
    match f {
        "success" | "failure" | "always" | "cancelled" => Some(0),
        "startsWith" | "endsWith" | "contains" | "matches" => Some(2),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Str(String),
    Ident(String),
    Op(&'static str),
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            let mut s = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err("a string is not closed".into()),
                    Some(&q) if q == c => {
                        // A doubled quote is a literal quote.
                        if chars.get(i + 1) == Some(&c) {
                            s.push(c);
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    Some(&ch) => {
                        s.push(ch);
                        i += 1;
                    }
                }
            }
            out.push(Tok::Str(s));
            continue;
        }
        if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || "_.-".contains(chars[i]))
            {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            if word.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '.') {
                out.push(Tok::Str(word));
            } else {
                out.push(Tok::Ident(word));
            }
            continue;
        }
        let two: String = chars[i..chars.len().min(i + 2)].iter().collect();
        let op = match two.as_str() {
            "==" => "==",
            "!=" => "!=",
            "&&" => "&&",
            "||" => "||",
            _ => match c {
                '!' => "!",
                '(' => "(",
                ')' => ")",
                ',' => ",",
                _ => return Err(format!("unexpected character {c:?}")),
            },
        };
        i += op.len();
        out.push(Tok::Op(op));
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
    checks_status: bool,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn eat(&mut self, op: &str) -> bool {
        if self.peek() == Some(&Tok::Op(leak(op))) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            Err("the expression is nested too deeply".into())
        } else {
            Ok(())
        }
    }

    fn or(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let mut e = self.and()?;
        while self.eat("||") {
            e = Expr::Or(Box::new(e), Box::new(self.and()?));
        }
        self.depth -= 1;
        Ok(e)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut e = self.not()?;
        while self.eat("&&") {
            e = Expr::And(Box::new(e), Box::new(self.not()?));
        }
        Ok(e)
    }

    fn not(&mut self) -> Result<Expr, String> {
        if self.eat("!") {
            self.enter()?;
            let e = Expr::Not(Box::new(self.not()?));
            self.depth -= 1;
            return Ok(e);
        }
        let left = self.primary()?;
        if self.eat("==") {
            return Ok(Expr::Eq(Box::new(left), Box::new(self.primary()?), true));
        }
        if self.eat("!=") {
            return Ok(Expr::Eq(Box::new(left), Box::new(self.primary()?), false));
        }
        Ok(left)
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let tok = self
            .peek()
            .cloned()
            .ok_or("the expression ends too early")?;
        self.pos += 1;
        match tok {
            Tok::Str(s) => Ok(Expr::Lit(Value::Str(s))),
            Tok::Op("(") => {
                let e = self.or()?;
                if !self.eat(")") {
                    return Err("missing )".into());
                }
                Ok(e)
            }
            Tok::Op(op) => Err(format!("unexpected {op:?}")),
            Tok::Ident(name) => match name.as_str() {
                "true" => Ok(Expr::Lit(Value::Bool(true))),
                "false" => Ok(Expr::Lit(Value::Bool(false))),
                "null" => Ok(Expr::Lit(Value::Null)),
                _ if self.eat("(") => {
                    let want = arity(&name).ok_or_else(|| format!("unknown function {name}()"))?;
                    let mut args = Vec::new();
                    if !self.eat(")") {
                        loop {
                            args.push(self.or()?);
                            if self.eat(")") {
                                break;
                            }
                            if !self.eat(",") {
                                return Err(format!("expected , or ) in {name}()"));
                            }
                        }
                    }
                    if args.len() != want {
                        return Err(format!("{name}() takes {want} argument(s)"));
                    }
                    if STATUS_FUNCTIONS.contains(&name.as_str()) {
                        self.checks_status = true;
                    }
                    Ok(Expr::Call(name, args))
                }
                _ if VARIABLES.contains(&name.as_str()) => Ok(Expr::Var(name)),
                _ => Err(format!(
                    "unknown name {name:?} (use {}, or quote text)",
                    VARIABLES.join(", ")
                )),
            },
        }
    }
}

/// The lexer's operators are 'static; this maps a borrowed one back for comparison.
fn leak(op: &str) -> &'static str {
    ["==", "!=", "&&", "||", "!", "(", ")", ","]
        .into_iter()
        .find(|o| *o == op)
        .unwrap_or("")
}

pub fn parse(src: &str) -> Result<Condition, String> {
    if src.len() > MAX_LEN {
        return Err(format!("conditions are limited to {MAX_LEN} characters"));
    }
    let toks = lex(src)?;
    if toks.is_empty() {
        return Err("the condition is empty".into());
    }
    let mut p = Parser {
        toks,
        pos: 0,
        depth: 0,
        checks_status: false,
    };
    let expr = p.or()?;
    if p.pos != p.toks.len() {
        return Err(format!("unexpected {:?}", p.toks[p.pos]));
    }
    Ok(Condition {
        expr,
        checks_status: p.checks_status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx(branch: &str, ok: bool, failed: bool) -> Context {
        let mut vars = HashMap::new();
        vars.insert("branch", Value::Str(branch.into()));
        vars.insert("event", Value::Str("push".into()));
        vars.insert("pull_request", Value::Null);
        Context {
            vars,
            needs_succeeded: ok,
            upstream_failed: failed,
            cancelled: false,
        }
    }

    #[test]
    fn evaluates() {
        let main = cx("main", true, false);
        let t = |s: &str, c: &Context| parse(s).unwrap().eval(c);
        assert!(t("branch == 'main'", &main));
        assert!(!t("branch != \"main\"", &main));
        assert!(t("event == 'push' && !(branch == 'dev')", &main));
        assert!(t("startsWith(branch, 'ma') || false", &main));
        assert!(t("matches('release/1.2', 'release/*')", &main));
        assert!(t("pull_request == null", &main));
        assert!(t("contains('it''s', '''')", &main));

        // Without a status function, failed needs skip the job.
        let failed = cx("main", false, true);
        assert!(!t("branch == 'main'", &failed));
        assert!(t("failure()", &failed));
        assert!(t("always() && branch == 'main'", &failed));
        assert!(!t("failure()", &main));
        assert!(t("success()", &main));
    }

    #[test]
    fn rejects() {
        for (src, want) in [
            ("", "empty"),
            ("branch ==", "ends too early"),
            ("branch = 'x'", "unexpected character"),
            ("secrets.TOKEN", "unknown name"),
            ("nope()", "unknown function"),
            ("startsWith(branch)", "takes 2"),
            ("(branch == 'x'", "missing )"),
            ("'open", "not closed"),
            ("branch 'x'", "unexpected"),
        ] {
            let err = parse(src).unwrap_err();
            assert!(err.contains(want), "{src:?}: {err}");
        }
        assert!(parse(&"(".repeat(100)).is_err(), "too deep");
    }
}
