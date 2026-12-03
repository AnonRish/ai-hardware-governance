//! Two-state, zero-delay, levelized simulation of Yosys generic gate-level netlists, a VCD writer over every
//! named net, and a VCD-to-SAIF converter (hwgov Extension F, ARCHITECTURE.md §18).
//!
//! The netlists are `synth -flatten; abc -g cmos2` output: `$_NOT_`, `$_NAND_`, `$_NOR_` and the fine-grained
//! positive-edge flip-flops (`$_DFF_P_`, `$_DFF_P{N,P}{0,1}_`, `$_DFFE_P{P,N}_`, `$_DFFE_P{N,P}{0,1}{P,N}_`).
//! `hwgov.power.gatesim.export_netlist` writes them from Yosys JSON in this line format:
//!
//! ```text
//! hwgov-gates 1 <top>
//! bits <n>                                   bit ids are 0 .. n-1
//! const <bit> <0|1>
//! clock <bit>
//! input <name> <width> <bit>...              LSB first
//! output <name> <width> <bit>...
//! gate NOT <y> <a> | gate NAND <y> <a> <b> | gate NOR <y> <a> <b>
//! ff <type> <q> <d> <clk> <reset|-> <enable|->   type = Yosys cell type without "$_" and the final "_"
//! net <name> <width> <bit>...                VCD variables (every Yosys netname)
//! ```
//!
//! One simulated cycle = new input values applied and settled with the clock low ([`Simulator::pre_edge`],
//! where the VCD sample of the cycle is taken: what a latch-based clock gate sees of its enable), then one
//! rising clock edge (all flip-flops update together; an active asynchronous reset wins) and a settle with the
//! clock high ([`Simulator::edge`], where the output trace is read: the order of
//! `hwgov.sim.CxxrtlSimulator.tick`). A window of N cycles is the N + 1 pre-edge samples of cycles W .. W + N:
//! its N intervals hold exactly the N clock edges of cycles W .. W + N - 1.

use std::collections::HashMap;
use std::fmt;
use std::io::Write;

/// Every failure is reported as text (netlist, stimulus and VCD problems are user input errors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn fail<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error(msg.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateKind {
    Not,
    Nand,
    Nor,
}

#[derive(Clone, Copy, Debug)]
pub struct Gate {
    pub kind: GateKind,
    pub y: usize,
    pub a: usize,
    pub b: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct FlipFlop {
    pub q: usize,
    pub d: usize,
    /// (bit, active level, value loaded while active)
    pub reset: Option<(usize, u8, u8)>,
    /// (bit, active level)
    pub enable: Option<(usize, u8)>,
}

#[derive(Clone, Debug)]
pub struct Port {
    pub name: String,
    pub bits: Vec<usize>,
}

#[derive(Debug)]
pub struct Netlist {
    pub top: String,
    pub nbits: usize,
    pub consts: Vec<(usize, u8)>,
    pub clock: Option<usize>,
    pub inputs: Vec<Port>,
    pub outputs: Vec<Port>,
    /// In evaluation order (levelized) after parsing.
    pub gates: Vec<Gate>,
    pub ffs: Vec<FlipFlop>,
    pub nets: Vec<Port>,
}

fn num(tok: Option<&str>, what: &str, line: usize) -> Result<usize> {
    match tok.map(str::parse::<usize>) {
        Some(Ok(v)) => Ok(v),
        _ => fail(format!("line {line}: bad {what}")),
    }
}

fn port(toks: &mut std::str::SplitWhitespace<'_>, line: usize, nbits: usize) -> Result<Port> {
    let name = match toks.next() {
        Some(n) => n.to_string(),
        None => return fail(format!("line {line}: missing name")),
    };
    let width = num(toks.next(), "width", line)?;
    let mut bits = Vec::with_capacity(width);
    for _ in 0..width {
        let b = num(toks.next(), "bit", line)?;
        if b >= nbits {
            return fail(format!("line {line}: bit {b} out of range"));
        }
        bits.push(b);
    }
    if toks.next().is_some() {
        return fail(format!("line {line}: trailing tokens"));
    }
    Ok(Port { name, bits })
}

fn optional_bit(tok: Option<&str>, line: usize, nbits: usize) -> Result<Option<usize>> {
    match tok {
        Some("-") => Ok(None),
        other => {
            let b = num(other, "bit", line)?;
            if b >= nbits {
                return fail(format!("line {line}: bit {b} out of range"));
            }
            Ok(Some(b))
        }
    }
}

/// (reset: (active level, value), enable: active level) of a flip-flop type.
type FlopPins = (Option<(u8, u8)>, Option<u8>);

/// Decode a fine-grained Yosys flip-flop type (positive-edge clock only).
fn ff_kind(kind: &str, line: usize) -> Result<FlopPins> {
    let level = |c: u8| -> Result<u8> {
        match c {
            b'P' => Ok(1),
            b'N' => Ok(0),
            _ => fail(format!("line {line}: bad polarity in {kind}")),
        }
    };
    let value = |c: u8| -> Result<u8> {
        match c {
            b'0' => Ok(0),
            b'1' => Ok(1),
            _ => fail(format!("line {line}: bad reset value in {kind}")),
        }
    };
    let (base, code) = match kind.split_once('_') {
        Some(parts) => parts,
        None => return fail(format!("line {line}: bad flip-flop type {kind}")),
    };
    let c = code.as_bytes();
    if c.first() != Some(&b'P') {
        return fail(format!(
            "line {line}: only positive-edge flip-flops are supported ({kind})"
        ));
    }
    match (base, c.len()) {
        ("DFF", 1) => Ok((None, None)),
        ("DFF", 3) => Ok((Some((level(c[1])?, value(c[2])?)), None)),
        ("DFFE", 2) => Ok((None, Some(level(c[1])?))),
        ("DFFE", 4) => Ok((Some((level(c[1])?, value(c[2])?)), Some(level(c[3])?))),
        _ => fail(format!("line {line}: unsupported flip-flop type {kind}")),
    }
}

impl Netlist {
    /// Parse the line format and levelize the gates (combinational loops, multiple drivers and undriven
    /// gate inputs are errors).
    pub fn parse(text: &str) -> Result<Netlist> {
        let mut lines = text.lines().enumerate();
        let top = match lines.next() {
            Some((_, l)) if l.starts_with("hwgov-gates 1 ") => {
                l["hwgov-gates 1 ".len()..].trim().to_string()
            }
            _ => return fail("not a hwgov-gates 1 netlist"),
        };
        let mut nl = Netlist {
            top,
            nbits: 0,
            consts: Vec::new(),
            clock: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            gates: Vec::new(),
            ffs: Vec::new(),
            nets: Vec::new(),
        };
        let mut have_bits = false;
        for (idx, raw) in lines {
            let line = idx + 1;
            let mut toks = raw.split_whitespace();
            let Some(word) = toks.next() else { continue };
            if !have_bits && word != "bits" {
                return fail(format!("line {line}: `bits` must come first"));
            }
            match word {
                "bits" => {
                    nl.nbits = num(toks.next(), "bit count", line)?;
                    have_bits = true;
                }
                "const" => {
                    let b = num(toks.next(), "bit", line)?;
                    let v = num(toks.next(), "value", line)?;
                    if b >= nl.nbits || v > 1 {
                        return fail(format!("line {line}: bad constant"));
                    }
                    nl.consts.push((b, v as u8));
                }
                "clock" => {
                    let b = num(toks.next(), "bit", line)?;
                    if b >= nl.nbits || nl.clock.is_some() {
                        return fail(format!("line {line}: bad clock"));
                    }
                    nl.clock = Some(b);
                }
                "input" => nl.inputs.push(port(&mut toks, line, nl.nbits)?),
                "output" => nl.outputs.push(port(&mut toks, line, nl.nbits)?),
                "net" => nl.nets.push(port(&mut toks, line, nl.nbits)?),
                "gate" => {
                    let kind = match toks.next() {
                        Some("NOT") => GateKind::Not,
                        Some("NAND") => GateKind::Nand,
                        Some("NOR") => GateKind::Nor,
                        other => return fail(format!("line {line}: unsupported gate {other:?}")),
                    };
                    let y = num(toks.next(), "output", line)?;
                    let a = num(toks.next(), "input", line)?;
                    let b = if kind == GateKind::Not {
                        a
                    } else {
                        num(toks.next(), "input", line)?
                    };
                    if y >= nl.nbits || a >= nl.nbits || b >= nl.nbits || toks.next().is_some() {
                        return fail(format!("line {line}: bad gate"));
                    }
                    nl.gates.push(Gate { kind, y, a, b });
                }
                "ff" => {
                    let kind = toks.next().unwrap_or("");
                    let (reset_kind, enable_kind) = ff_kind(kind, line)?;
                    let q = num(toks.next(), "q", line)?;
                    let d = num(toks.next(), "d", line)?;
                    let _clk = num(toks.next(), "clock", line)?;
                    let r = optional_bit(toks.next(), line, nl.nbits)?;
                    let e = optional_bit(toks.next(), line, nl.nbits)?;
                    if q >= nl.nbits || d >= nl.nbits {
                        return fail(format!("line {line}: bad flip-flop"));
                    }
                    let reset = match (reset_kind, r) {
                        (Some((level, value)), Some(bit)) => Some((bit, level, value)),
                        (None, None) => None,
                        _ => return fail(format!("line {line}: reset pin does not match {kind}")),
                    };
                    let enable = match (enable_kind, e) {
                        (Some(level), Some(bit)) => Some((bit, level)),
                        (None, None) => None,
                        _ => return fail(format!("line {line}: enable pin does not match {kind}")),
                    };
                    nl.ffs.push(FlipFlop {
                        q,
                        d,
                        reset,
                        enable,
                    });
                }
                other => return fail(format!("line {line}: unknown record {other}")),
            }
        }
        nl.levelize()?;
        Ok(nl)
    }

    fn levelize(&mut self) -> Result<()> {
        // driver: 0 = none, 1 = source (const / input / clock / flip-flop), 2 + g = gate g
        fn claim(driver: &mut [usize], bit: usize, who: usize) -> Result<()> {
            if driver[bit] != 0 {
                return fail(format!("bit {bit} has more than one driver"));
            }
            driver[bit] = who;
            Ok(())
        }
        let mut driver = vec![0usize; self.nbits];
        for &(b, _) in &self.consts {
            claim(&mut driver, b, 1)?;
        }
        if let Some(c) = self.clock {
            claim(&mut driver, c, 1)?;
        }
        for p in &self.inputs {
            for &b in &p.bits {
                if Some(b) != self.clock {
                    claim(&mut driver, b, 1)?;
                }
            }
        }
        for ff in &self.ffs {
            claim(&mut driver, ff.q, 1)?;
        }
        for (g, gate) in self.gates.iter().enumerate() {
            claim(&mut driver, gate.y, 2 + g)?;
        }
        // Kahn's algorithm over gate -> gate dependencies.
        let n = self.gates.len();
        let mut indegree = vec![0usize; n];
        let mut users: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (g, gate) in self.gates.iter().enumerate() {
            let pins = [gate.a, gate.b];
            let inputs = if gate.kind == GateKind::Not {
                &pins[..1]
            } else {
                &pins[..]
            };
            for &i in inputs {
                match driver[i] {
                    0 => return fail(format!("gate input bit {i} is undriven")),
                    1 => {}
                    d => {
                        indegree[g] += 1;
                        users[d - 2].push(g);
                    }
                }
            }
        }
        for ff in &self.ffs {
            let mut pins = vec![ff.d];
            if let Some((r, _, _)) = ff.reset {
                pins.push(r);
            }
            if let Some((e, _)) = ff.enable {
                pins.push(e);
            }
            if pins.iter().any(|&p| driver[p] == 0) {
                return fail(format!("flip-flop {} has an undriven input", ff.q));
            }
        }
        let mut order = Vec::with_capacity(n);
        let mut ready: Vec<usize> = (0..n).filter(|&g| indegree[g] == 0).collect();
        while let Some(g) = ready.pop() {
            order.push(g);
            for &u in &users[g] {
                indegree[u] -= 1;
                if indegree[u] == 0 {
                    ready.push(u);
                }
            }
        }
        if order.len() != n {
            return fail("the netlist has a combinational loop");
        }
        // Group by logic level (1 + the deepest driving gate): gates of one level are independent of each
        // other, so consecutive evaluations do not wait on each other's stores.
        let mut level = vec![0usize; n];
        for &g in &order {
            for &u in &users[g] {
                level[u] = level[u].max(level[g] + 1);
            }
        }
        order.sort_by_key(|&g| level[g]);
        self.gates = order.into_iter().map(|g| self.gates[g]).collect();
        Ok(())
    }

    pub fn input(&self, name: &str) -> Option<&Port> {
        self.inputs.iter().find(|p| p.name == name)
    }
}

/// One gate of the evaluation program: `y = !(a & b)` (`or == 0`; a NOT is a NAND with `b == a`) or
/// `y = !(a | b)` (`or == 1`), evaluated without a data-dependent branch.
#[derive(Clone, Copy)]
struct Op {
    y: u32,
    a: u32,
    b: u32,
    or: u8,
}

/// Simulation state: one byte (0 / 1) per bit.
pub struct Simulator<'a> {
    nl: &'a Netlist,
    v: Vec<u8>,
    next: Vec<u8>,
    prog: Vec<Op>,
    resets: Vec<(u32, u8, u8, u32)>, // (reset bit, active level, value, q)
}

impl<'a> Simulator<'a> {
    pub fn new(nl: &'a Netlist) -> Simulator<'a> {
        let mut v = vec![0u8; nl.nbits];
        for &(b, val) in &nl.consts {
            v[b] = val;
        }
        if let Some(c) = nl.clock {
            v[c] = 1;
        }
        // Bit ids fit u32: `parse` bounds them by `bits`, and a netlist of 2^32 bits is not plausible.
        let id = |b: usize| u32::try_from(b).expect("bit id exceeds u32");
        let prog = nl
            .gates
            .iter()
            .map(|g| Op {
                y: id(g.y),
                a: id(g.a),
                b: id(if g.kind == GateKind::Not { g.a } else { g.b }),
                or: u8::from(g.kind == GateKind::Nor),
            })
            .collect();
        let resets = nl
            .ffs
            .iter()
            .filter_map(|ff| {
                ff.reset
                    .map(|(r, level, value)| (id(r), level, value, id(ff.q)))
            })
            .collect();
        let mut sim = Simulator {
            nl,
            v,
            next: vec![0u8; nl.ffs.len()],
            prog,
            resets,
        };
        sim.settle();
        sim
    }

    pub fn value(&self, bit: usize) -> u8 {
        self.v[bit]
    }

    pub fn values(&self) -> &[u8] {
        &self.v
    }

    /// Drive an input port (LSB-first bits of `value`, a little-endian list of 64-bit words).
    pub fn set_input(&mut self, port: &Port, words: &[u64]) {
        for (i, &b) in port.bits.iter().enumerate() {
            if Some(b) == self.nl.clock {
                continue;
            }
            let w = words.get(i / 64).copied().unwrap_or(0);
            self.v[b] = ((w >> (i % 64)) & 1) as u8;
        }
    }

    fn settle(&mut self) {
        let v = &mut self.v;
        for &(r, level, value, q) in &self.resets {
            if v[r as usize] == level {
                v[q as usize] = value;
            }
        }
        for op in &self.prog {
            let (a, b) = (v[op.a as usize], v[op.b as usize]);
            let (and, or) = (a & b, a | b);
            v[op.y as usize] = 1 ^ (and ^ ((and ^ or) & op.or));
        }
    }

    /// One cycle with the inputs already set: [`Simulator::pre_edge`] then [`Simulator::edge`].
    pub fn cycle(&mut self) {
        self.pre_edge();
        self.edge();
    }

    /// Settle the new inputs with the clock low (the pre-edge sample point).
    pub fn pre_edge(&mut self) {
        if let Some(c) = self.nl.clock {
            self.v[c] = 0;
        }
        self.settle();
    }

    /// The rising edge: every flip-flop updates at once, then settle with the clock high.
    pub fn edge(&mut self) {
        if let Some(c) = self.nl.clock {
            self.v[c] = 1;
        }
        for (k, ff) in self.nl.ffs.iter().enumerate() {
            let v = &self.v;
            self.next[k] = match (ff.reset, ff.enable) {
                (Some((r, level, value)), _) if v[r] == level => value,
                (_, Some((e, level))) if v[e] != level => v[ff.q],
                _ => v[ff.d],
            };
        }
        for (k, ff) in self.nl.ffs.iter().enumerate() {
            self.v[ff.q] = self.next[k];
        }
        self.settle();
    }

    /// The value of a port as little-endian 64-bit words.
    pub fn port_words(&self, port: &Port) -> Vec<u64> {
        let mut words = vec![0u64; port.bits.len().div_ceil(64).max(1)];
        for (i, &b) in port.bits.iter().enumerate() {
            words[i / 64] |= u64::from(self.v[b]) << (i % 64);
        }
        words
    }
}

/// Hex of little-endian 64-bit words, most significant digit first, no leading zeros ("0" for zero).
pub fn words_to_hex(words: &[u64]) -> String {
    let mut s = String::new();
    for &w in words.iter().rev() {
        if s.is_empty() {
            if w != 0 {
                s = format!("{w:x}");
            }
        } else {
            s.push_str(&format!("{w:016x}"));
        }
    }
    if s.is_empty() {
        s.push('0');
    }
    s
}

pub fn hex_to_words(text: &str, width: usize) -> Result<Vec<u64>> {
    let nwords = width.div_ceil(64).max(1);
    let mut words = vec![0u64; nwords];
    let digits = text.trim_start_matches('0');
    if digits.len() > nwords * 16 {
        return fail(format!("value {text} wider than {width} bits"));
    }
    for (i, ch) in digits.bytes().rev().enumerate() {
        let d = match (ch as char).to_digit(16) {
            Some(d) => u64::from(d),
            None => return fail(format!("bad hex value {text}")),
        };
        words[i / 16] |= d << (4 * (i % 16));
    }
    if !width.is_multiple_of(64) {
        let top = words[nwords - 1];
        if top >> (width % 64) != 0 {
            return fail(format!("value {text} wider than {width} bits"));
        }
    }
    Ok(words)
}

/// VCD identifier code `i` (bijective base 94 over the printable characters).
pub fn vcd_code(mut i: usize) -> String {
    let mut s = String::new();
    loop {
        s.push(char::from(33 + (i % 94) as u8));
        i /= 94;
        if i == 0 {
            break;
        }
        i -= 1;
    }
    s
}

/// Writes one sample per cycle of every named net.
pub struct VcdWriter<W: Write> {
    out: W,
    codes: Vec<String>,
    prev: Vec<u8>,
    started: bool,
    buf: Vec<u8>,
}

impl<W: Write> VcdWriter<W> {
    pub fn new(mut out: W, nl: &Netlist, timescale_ns: u32) -> std::io::Result<VcdWriter<W>> {
        writeln!(
            out,
            "$version hwgov-gatesim {} $end",
            env!("CARGO_PKG_VERSION")
        )?;
        writeln!(out, "$timescale {timescale_ns} ns $end")?;
        writeln!(out, "$scope module {} $end", nl.top)?;
        let codes: Vec<String> = (0..nl.nets.len()).map(vcd_code).collect();
        for (net, code) in nl.nets.iter().zip(&codes) {
            writeln!(
                out,
                "$var wire {} {} {} $end",
                net.bits.len(),
                code,
                net.name
            )?;
        }
        writeln!(out, "$upscope $end")?;
        writeln!(out, "$enddefinitions $end")?;
        Ok(VcdWriter {
            out,
            codes,
            prev: vec![0u8; nl.nbits],
            started: false,
            buf: Vec::with_capacity(1 << 16),
        })
    }

    pub fn sample(&mut self, nl: &Netlist, values: &[u8], time: u64) -> std::io::Result<()> {
        let buf = &mut self.buf;
        buf.clear();
        buf.push(b'#');
        buf.extend_from_slice(time.to_string().as_bytes());
        buf.push(b'\n');
        for (net, code) in nl.nets.iter().zip(&self.codes) {
            let changed = !self.started || net.bits.iter().any(|&b| values[b] != self.prev[b]);
            if !changed {
                continue;
            }
            if net.bits.len() == 1 {
                buf.push(b'0' + values[net.bits[0]]);
            } else {
                buf.push(b'b');
                buf.extend(net.bits.iter().rev().map(|&b| b'0' + values[b]));
                buf.push(b' ');
            }
            buf.extend_from_slice(code.as_bytes());
            buf.push(b'\n');
        }
        self.out.write_all(buf)?;
        self.prev.copy_from_slice(values);
        self.started = true;
        Ok(())
    }

    pub fn finish(mut self) -> std::io::Result<W> {
        self.out.flush()?;
        Ok(self.out)
    }
}

/// SAIF quantities of one bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitActivity {
    pub t0: u64,
    pub t1: u64,
    pub tc: u64,
}

pub struct Activity {
    pub design: String,
    pub timescale: (u64, String),
    pub duration: u64,
    /// SAIF net name -> activity ("n" for a 1-bit net, "n[i]" for bit i of a vector)
    pub nets: Vec<(String, BitActivity)>,
}

#[derive(Clone, Copy, Default)]
struct BitState {
    value: u8,
    last: u64, // time of the last change
    t1: u64,
    tc: u64,
}

struct Var {
    names: Vec<String>,
    known: bool,
    bits: Vec<BitState>, // LSB first
}

/// The inverse of [`vcd_code`]: every string over the 94 printable characters is a numeral of the bijective
/// base-94 system, so any VCD's identifier codes map one-to-one onto integers.
pub fn code_index(code: &str) -> Option<usize> {
    let mut digits = code.as_bytes().iter().rev();
    let &last = digits.next()?;
    if !(33..=126).contains(&last) {
        return None;
    }
    let mut acc = usize::from(last - 33);
    for &c in digits {
        if !(33..=126).contains(&c) {
            return None;
        }
        acc = usize::from(c - 33).checked_add(acc.checked_add(1)?.checked_mul(94)?)?;
    }
    Some(acc)
}

const DIRECT_CODES: usize = 1 << 22;

/// Identifier-code lookup: short codes index a table, longer ones fall back to a map.
struct CodeTable<'a> {
    direct: Vec<u32>,
    other: HashMap<&'a str, usize>,
}

impl<'a> CodeTable<'a> {
    fn new() -> CodeTable<'a> {
        CodeTable {
            direct: Vec::new(),
            other: HashMap::new(),
        }
    }

    fn get(&self, code: &str) -> Option<usize> {
        match code_index(code) {
            Some(i) if i < DIRECT_CODES => self
                .direct
                .get(i)
                .copied()
                .filter(|&k| k != u32::MAX)
                .map(|k| k as usize),
            _ => self.other.get(code).copied(),
        }
    }

    fn insert(&mut self, code: &'a str, k: usize) {
        match code_index(code) {
            Some(i) if i < DIRECT_CODES => {
                if i >= self.direct.len() {
                    self.direct.resize(i + 1, u32::MAX);
                }
                self.direct[i] = u32::try_from(k).expect("fewer than 2^32 VCD variables");
            }
            _ => {
                self.other.insert(code, k);
            }
        }
    }
}

/// Per-bit T0 / T1 / TC of every declared net of a two-state VCD, from the first time stamp to `end`
/// (default: the last time stamp + 1). Bit-for-bit the algorithm of `hwgov.power.saif.vcd_activity`.
pub fn vcd_activity(vcd: &str, design: &str, end: Option<u64>) -> Result<Activity> {
    let Some(head_end) = vcd.find("$enddefinitions") else {
        return fail("no $enddefinitions");
    };
    let header = &vcd[..head_end];
    let mut timescale = (1u64, "ns".to_string());
    let mut vars: Vec<Var> = Vec::new();
    let mut by_code = CodeTable::new();
    let htoks: Vec<&str> = header.split_whitespace().collect();
    let mut i = 0;
    while i < htoks.len() {
        match htoks[i] {
            "$timescale" => {
                let mut spec = String::new();
                i += 1;
                while i < htoks.len() && htoks[i] != "$end" {
                    spec.push_str(htoks[i]);
                    i += 1;
                }
                let digits: String = spec.chars().take_while(char::is_ascii_digit).collect();
                let unit: String = spec.chars().skip_while(char::is_ascii_digit).collect();
                match digits.parse::<u64>() {
                    Ok(n) if !unit.is_empty() => timescale = (n, unit),
                    _ => return fail(format!("bad timescale {spec}")),
                }
            }
            "$var" => {
                if i + 4 >= htoks.len() {
                    return fail("truncated $var");
                }
                let width: usize = match htoks[i + 2].parse() {
                    Ok(w) if w > 0 => w,
                    _ => return fail(format!("bad width {}", htoks[i + 2])),
                };
                let code = htoks[i + 3];
                let name = htoks[i + 4].to_string();
                match by_code.get(code) {
                    Some(k) => {
                        if vars[k].bits.len() != width {
                            return fail(format!("identifier {code} declared with two widths"));
                        }
                        vars[k].names.push(name);
                    }
                    None => {
                        by_code.insert(code, vars.len());
                        vars.push(Var {
                            names: vec![name],
                            known: false,
                            bits: vec![BitState::default(); width],
                        });
                    }
                }
                while i < htoks.len() && htoks[i] != "$end" {
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if vars.is_empty() {
        return fail("no variables");
    }
    let body_start = match vcd[head_end + "$enddefinitions".len()..].find("$end") {
        Some(k) => head_end + "$enddefinitions".len() + k + 4,
        None => return fail("unterminated $enddefinitions"),
    };
    let mut toks = vcd[body_start..].split_whitespace();
    let mut start: Option<u64> = None;
    let mut time = 0u64;
    let mut scratch: Vec<u8> = Vec::new();
    while let Some(tok) = toks.next() {
        let first = tok.as_bytes()[0];
        let (code, bits_lsb_first): (&str, &[u8]) = match first {
            b'#' => {
                time = match tok[1..].parse() {
                    Ok(t) => t,
                    Err(_) => return fail(format!("bad time {tok}")),
                };
                if start.is_none() {
                    start = Some(time);
                }
                continue;
            }
            b'0' | b'1' => {
                scratch.clear();
                scratch.push(first - b'0');
                (&tok[1..], &scratch[..])
            }
            b'b' | b'B' => {
                scratch.clear();
                for &c in tok.as_bytes()[1..].iter().rev() {
                    match c {
                        b'0' | b'1' => scratch.push(c - b'0'),
                        _ => return fail(format!("not a two-state vector value: {tok}")),
                    }
                }
                match toks.next() {
                    Some(code) => (code, &scratch[..]),
                    None => return fail("vector value without identifier"),
                }
            }
            b'$' => continue,
            _ => return fail(format!("unsupported VCD token {tok}")),
        };
        let Some(k) = by_code.get(code) else {
            return fail(format!("undeclared identifier {code}"));
        };
        if start.is_none() {
            start = Some(time);
        }
        let var = &mut vars[k];
        let width = var.bits.len();
        if bits_lsb_first.len() > width && bits_lsb_first[width..].iter().any(|&b| b != 0) {
            return fail(format!(
                "value wider than {width} bits for {}",
                var.names[0]
            ));
        }
        if !var.known {
            for (j, st) in var.bits.iter_mut().enumerate() {
                st.value = bits_lsb_first.get(j).copied().unwrap_or(0);
                st.last = time;
            }
            var.known = true;
            continue;
        }
        for (j, st) in var.bits.iter_mut().enumerate() {
            let new = bits_lsb_first.get(j).copied().unwrap_or(0);
            if new != st.value {
                if st.value == 1 {
                    st.t1 += time - st.last;
                }
                st.last = time;
                st.tc += 1;
                st.value = new;
            }
        }
    }
    let Some(start) = start else {
        return fail("no value changes");
    };
    let stop = end.unwrap_or(time + 1);
    if stop < time {
        return fail("end must not be before the last time stamp");
    }
    let mut nets = Vec::new();
    for var in &vars {
        if !var.known {
            return fail(format!("{} never received a value", var.names[0]));
        }
        let width = var.bits.len();
        for (j, st) in var.bits.iter().enumerate() {
            let ones = st.t1 + if st.value == 1 { stop - st.last } else { 0 };
            let act = BitActivity {
                t0: stop - start - ones,
                t1: ones,
                tc: st.tc,
            };
            for name in &var.names {
                let key = if width == 1 {
                    name.clone()
                } else {
                    format!("{name}[{j}]")
                };
                nets.push((key, act));
            }
        }
    }
    nets.sort_by(|a, b| a.0.cmp(&b.0));
    for pair in nets.windows(2) {
        if pair[0].0 == pair[1].0 && pair[0].1 != pair[1].1 {
            return fail(format!(
                "net {} declared twice with different activity",
                pair[0].0
            ));
        }
    }
    nets.dedup_by(|a, b| a.0 == b.0);
    Ok(Activity {
        design: design.to_string(),
        timescale,
        duration: stop - start,
        nets,
    })
}

fn saif_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('\\');
            out.push(ch);
        }
    }
    out
}

/// SAIF 2.0, backward, one flat instance: byte-for-byte the format of `hwgov.power.saif.write_saif`.
pub fn write_saif(activity: &Activity) -> String {
    let mut s = String::new();
    s.push_str("(SAIFILE\n(SAIFVERSION \"2.0\")\n(DIRECTION \"backward\")\n");
    s.push_str(&format!("(DESIGN \"{}\")\n", activity.design));
    s.push_str(
        "(VENDOR \"hwgov\")\n(PROGRAM_NAME \"hwgov-saif\")\n(VERSION \"1\")\n(DIVIDER / )\n",
    );
    s.push_str(&format!(
        "(TIMESCALE {} {})\n",
        activity.timescale.0, activity.timescale.1
    ));
    s.push_str(&format!("(DURATION {})\n", activity.duration));
    s.push_str(&format!("(INSTANCE {}\n  (NET\n", activity.design));
    for (name, a) in &activity.nets {
        s.push_str(&format!(
            "    ({} (T0 {}) (T1 {}) (TX 0) (TC {}) (IG 0))\n",
            saif_name(name),
            a.t0,
            a.t1,
            a.tc
        ));
    }
    s.push_str("  )\n)\n)\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    // y = !(a & b) registered: q <= y on every edge; r async-resets the flop (active low).
    const TINY: &str =
        "hwgov-gates 1 tiny\nbits 6\nclock 0\ninput clk 1 0\ninput a 1 1\ninput b 1 2\n\
                        input r 1 5\noutput q 1 4\ngate NAND 3 1 2\nff DFF_PN0 4 3 0 5 -\n\
                        net a 1 1\nnet b 1 2\nnet y 1 3\nnet q 1 4\nnet ab 2 1 2\n";

    #[test]
    fn parses_levelizes_and_simulates_a_registered_nand() {
        let nl = Netlist::parse(TINY).unwrap();
        let mut sim = Simulator::new(&nl);
        let (a, b, r) = (
            nl.input("a").unwrap().clone(),
            nl.input("b").unwrap().clone(),
            nl.input("r").unwrap().clone(),
        );
        sim.set_input(&r, &[1]);
        for (va, vb, want_q) in [(1, 1, 0), (0, 1, 1), (1, 1, 0), (0, 0, 1)] {
            sim.set_input(&a, &[va]);
            sim.set_input(&b, &[vb]);
            sim.cycle();
            assert_eq!(sim.value(4), want_q);
        }
        sim.set_input(&r, &[0]);
        sim.set_input(&a, &[0]);
        sim.cycle();
        assert_eq!(sim.value(4), 0, "async reset wins over the edge");
    }

    #[test]
    fn rejects_loops_double_drivers_and_undriven_inputs() {
        let looped = "hwgov-gates 1 t\nbits 3\ninput a 1 0\ngate NAND 1 0 2\ngate NOT 2 1\n";
        assert!(Netlist::parse(looped).unwrap_err().0.contains("loop"));
        let double = "hwgov-gates 1 t\nbits 2\ninput a 1 0\ngate NOT 1 0\ngate NOT 1 0\n";
        assert!(Netlist::parse(double)
            .unwrap_err()
            .0
            .contains("more than one driver"));
        let undriven = "hwgov-gates 1 t\nbits 2\ngate NOT 1 0\n";
        assert!(Netlist::parse(undriven).unwrap_err().0.contains("undriven"));
        let negedge = "hwgov-gates 1 t\nbits 3\ninput d 1 0\ninput c 1 1\nff DFF_N 2 0 1 - -\n";
        assert!(Netlist::parse(negedge)
            .unwrap_err()
            .0
            .contains("positive-edge"));
    }

    #[test]
    fn vcd_round_trip_gives_exact_toggle_counts_and_times() {
        let nl = Netlist::parse(TINY).unwrap();
        let mut sim = Simulator::new(&nl);
        let (a, b, r) = (
            nl.input("a").unwrap().clone(),
            nl.input("b").unwrap().clone(),
            nl.input("r").unwrap().clone(),
        );
        let mut w = VcdWriter::new(Vec::new(), &nl, 1).unwrap();
        sim.set_input(&r, &[1]);
        let pattern = [(1u64, 1u64), (0, 1), (0, 1), (1, 1), (1, 0)];
        for (t, &(va, vb)) in pattern.iter().enumerate() {
            sim.set_input(&a, &[va]);
            sim.set_input(&b, &[vb]);
            sim.cycle();
            w.sample(&nl, sim.values(), t as u64).unwrap();
        }
        let vcd = String::from_utf8(w.finish().unwrap()).unwrap();
        let act = vcd_activity(&vcd, "tiny", None).unwrap();
        let get = |n: &str| act.nets.iter().find(|(k, _)| k == n).unwrap().1;
        assert_eq!(act.duration, 5);
        assert_eq!(
            get("a"),
            BitActivity {
                t0: 2,
                t1: 3,
                tc: 2
            }
        );
        assert_eq!(
            get("b"),
            BitActivity {
                t0: 1,
                t1: 4,
                tc: 1
            }
        );
        assert_eq!(get("ab[0]"), get("a"));
        assert_eq!(get("ab[1]"), get("b"));
        // y = nand(a, b) per sample: 0 1 1 0 1 -> two 0->1 / 1->0 changes plus one
        assert_eq!(
            get("y"),
            BitActivity {
                t0: 2,
                t1: 3,
                tc: 3
            }
        );
        let saif = write_saif(&act);
        assert!(saif.contains("    (ab\\[1\\] (T0 1) (T1 4) (TX 0) (TC 1) (IG 0))\n"));
    }

    #[test]
    fn hex_words_round_trip() {
        for (text, width) in [
            ("0", 1),
            ("1", 1),
            ("deadbeef", 32),
            ("1ffffffffffffffff", 65),
        ] {
            let words = hex_to_words(text, width).unwrap();
            assert_eq!(words_to_hex(&words), text);
        }
        assert!(hex_to_words("1f", 4).is_err());
        assert!(hex_to_words("xyz", 12).is_err());
    }

    #[test]
    fn vcd_codes_are_unique_and_decode_back() {
        let codes: std::collections::HashSet<String> = (0..20_000).map(vcd_code).collect();
        assert_eq!(codes.len(), 20_000);
        for i in [0usize, 1, 93, 94, 95, 8_929, 8_930, 900_000, 5_000_000] {
            assert_eq!(code_index(&vcd_code(i)), Some(i), "{i}");
        }
        assert_eq!(code_index(""), None);
        assert_eq!(code_index("a b"), None);
    }
}
