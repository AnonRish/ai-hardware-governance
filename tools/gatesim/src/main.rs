//! `gatesim run <netlist> <stimulus> <vcd-out|-> <trace-out> [first last]`: simulate every stimulus line as
//! one cycle; the VCD holds the pre-edge samples of cycles `first ..= last` (default: all), the trace one line
//! of post-edge output values per cycle.
//! `gatesim saif <vcd> <design> <saif-out> [end]`: per-bit SAIF of a VCD (`hwgov.power.saif` format).
//!
//! Stimulus: a first line `inputs <name>...` (every input port except the clock, in any order), then one line
//! of hexadecimal values per cycle. Trace: a first line `outputs <name>...`, then the output values (hex) after
//! each cycle.

use std::fs;
use std::io::{BufWriter, Write};
use std::process::ExitCode;

use gatesim::{
    hex_to_words, vcd_activity, words_to_hex, write_saif, Error, Netlist, Simulator, VcdWriter,
};

type Failure = Box<dyn std::error::Error>;

const USAGE: &str =
    "usage: gatesim run <netlist> <stimulus> <vcd-out|-> <trace-out> [first last]\n       \
                     gatesim saif <vcd> <design> <saif-out> [end]";

fn number(text: &str, what: &str) -> Result<u64, Failure> {
    text.parse::<u64>()
        .map_err(|_| Error(format!("bad {what} {text}")).into())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gatesim: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), Failure> {
    match args.first().map(String::as_str) {
        Some("run") if args.len() == 5 || args.len() == 7 => {
            let range = if args.len() == 7 {
                let (first, last) = (
                    number(&args[5], "first cycle")?,
                    number(&args[6], "last cycle")?,
                );
                if last < first {
                    return Err(Error("last cycle before first cycle".into()).into());
                }
                (first, last)
            } else {
                (0, u64::MAX)
            };
            simulate(&args[1], &args[2], &args[3], &args[4], range)
        }
        Some("saif") if args.len() == 4 || args.len() == 5 => {
            let end = match args.get(4) {
                Some(t) => Some(number(t, "end time")?),
                None => None,
            };
            let vcd = fs::read_to_string(&args[1])?;
            let activity = vcd_activity(&vcd, &args[2], end)?;
            fs::write(&args[3], write_saif(&activity))?;
            Ok(())
        }
        _ => Err(Error(USAGE.to_string()).into()),
    }
}

fn simulate(
    netlist: &str,
    stimulus: &str,
    vcd_out: &str,
    trace_out: &str,
    (first, last): (u64, u64),
) -> Result<(), Failure> {
    let nl = Netlist::parse(&fs::read_to_string(netlist)?)?;
    let text = fs::read_to_string(stimulus)?;
    let mut lines = text.lines();
    let header = lines.next().ok_or_else(|| Error("empty stimulus".into()))?;
    let mut names = header.split_whitespace();
    if names.next() != Some("inputs") {
        return Err(Error("stimulus must start with `inputs`".into()).into());
    }
    let mut ports = Vec::new();
    for name in names {
        let port = nl
            .input(name)
            .ok_or_else(|| Error(format!("no input port {name}")))?;
        ports.push(port.clone());
    }
    let clock = nl.clock;
    for p in &nl.inputs {
        let is_clock = p.bits.len() == 1 && Some(p.bits[0]) == clock;
        if !is_clock && !ports.iter().any(|q| q.name == p.name) {
            return Err(Error(format!("stimulus does not drive input {}", p.name)).into());
        }
    }
    let mut sim = Simulator::new(&nl);
    let mut vcd = if vcd_out == "-" {
        None
    } else {
        Some(VcdWriter::new(
            BufWriter::with_capacity(1 << 20, fs::File::create(vcd_out)?),
            &nl,
            1,
        )?)
    };
    let mut trace = BufWriter::new(fs::File::create(trace_out)?);
    let out_names: Vec<&str> = nl.outputs.iter().map(|p| p.name.as_str()).collect();
    writeln!(trace, "outputs {}", out_names.join(" "))?;
    let mut time = 0u64;
    let timing = std::env::var_os("HWGOV_GATESIM_TIMING").is_some();
    let (mut t_in, mut t_cycle, mut t_vcd, mut t_out) = (0f64, 0f64, 0f64, 0f64);
    let started = std::time::Instant::now();
    for (k, line) in lines.enumerate() {
        let t0 = std::time::Instant::now();
        let values: Vec<&str> = line.split_whitespace().collect();
        if values.is_empty() {
            continue;
        }
        if values.len() != ports.len() {
            return Err(Error(format!(
                "stimulus line {}: {} values for {} inputs",
                k + 2,
                values.len(),
                ports.len()
            ))
            .into());
        }
        for (port, value) in ports.iter().zip(&values) {
            sim.set_input(port, &hex_to_words(value, port.bits.len())?);
        }
        let t1 = std::time::Instant::now();
        sim.pre_edge();
        let t2 = std::time::Instant::now();
        if let Some(w) = vcd.as_mut() {
            if (first..=last).contains(&time) {
                w.sample(&nl, sim.values(), time)?;
            }
        }
        let t3 = std::time::Instant::now();
        sim.edge();
        let t3b = std::time::Instant::now();
        let row: Vec<String> = nl
            .outputs
            .iter()
            .map(|p| words_to_hex(&sim.port_words(p)))
            .collect();
        writeln!(trace, "{}", row.join(" "))?;
        let t4 = std::time::Instant::now();
        t_in += (t1 - t0).as_secs_f64();
        t_cycle += (t2 - t1).as_secs_f64() + (t3b - t3).as_secs_f64();
        t_vcd += (t3 - t2).as_secs_f64();
        t_out += (t4 - t3b).as_secs_f64();
        time += 1;
    }
    if let Some(w) = vcd {
        w.finish()?;
    }
    trace.flush()?;
    if timing {
        eprintln!(
            "gatesim: {time} cycles in {:.3} s (inputs {t_in:.3}, cycle {t_cycle:.3}, vcd {t_vcd:.3}, \
             trace {t_out:.3}); {} gates, {} flip-flops",
            started.elapsed().as_secs_f64(),
            nl.gates.len(),
            nl.ffs.len()
        );
    }
    Ok(())
}
