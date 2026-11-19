//! `flexheg-sim`: host simulator that drives the firmware state machine over a line protocol on
//! stdin/stdout, so independent test harnesses (Python) can exercise the real firmware logic with
//! messages they sign themselves. One command per line; every command answers exactly one line:
//! `OK key=value ...` or `ERR <Error>`.
//!
//! ```text
//! CONFIG fleet=<hex32> hb_keys=<hex32,..> hb_t=<n> hb_max=<s> lic_keys=<..> lic_t=<n>
//!        rel_keys=<..> rel_t=<n> cls_keys=<..> cls_meas=<..> model=<hex32> fw=<u32>
//!        boot=<u64> fuses=<u32> burned=<u32> min_policy=<u32> pod=<hex16>
//! ENROLL identity=<hex32> seed=<hex32>            -> OK helper=<hex> (factory enrollment, simulated PUF)
//! PROVISION identity=<hex32> helper=<hex> noise_ppm=<u32> noise_seed=<u64>
//! TIME <u64> | SENSORS mesh= lid= light= temp_mc= volt_mv= battery_mv= main= | TICK
//! HEARTBEAT <hex> | LICENSE <hex> | FWUPDATE <hex> | WINDOW <hex>
//! SNAPSHOT nonce=<hex16> digest=<hex32>           -> OK body=<hex> sig=<hex>
//! AUTHORIZE body=<hex> sig=<hex> tokens=<hex>     -> OK ctr=<u32> tag=<hex32>
//! CONSUME <pflop> | LOCATE anchor=<hex16> nonce=<hex32> | STATUS | SESSIONKEY | EXIT
//! ```
//!
//! `SESSIONKEY` models the in-enclosure key bus from the key manager to the AWIC `mac_key` port so
//! end-to-end tests can drive the RTL; on hardware that bus is never host-visible.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use flexheg_fw::counter::RamFuseBank;
use flexheg_fw::heartbeat::HeartbeatPolicy;
use flexheg_fw::puf::{enroll, HelperData, SimulatedPuf, RESPONSE_BYTES};
use flexheg_fw::quorum::AuthoritySet;
use flexheg_fw::tamper::{SensorLimits, SensorReadings};
use flexheg_fw::ticket::ClassifierRegistry;
use flexheg_fw::{DeviceConfig, FwError, SecureProcessor};

type Device = SecureProcessor<RamFuseBank>;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn unhex(text: &str) -> Result<Vec<u8>, FwError> {
    if text.len() % 2 != 0 {
        return Err(FwError::Malformed);
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| FwError::Malformed))
        .collect()
}

fn unhex_n<const N: usize>(text: &str) -> Result<[u8; N], FwError> {
    unhex(text)?.try_into().map_err(|_| FwError::Malformed)
}

fn key_list(text: &str) -> Result<Vec<[u8; 32]>, FwError> {
    text.split(',')
        .filter(|s| !s.is_empty())
        .map(unhex_n::<32>)
        .collect()
}

fn kv(args: &[&str]) -> HashMap<String, String> {
    args.iter()
        .filter_map(|a| a.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn field<'a>(map: &'a HashMap<String, String>, key: &str) -> Result<&'a str, FwError> {
    map.get(key).map(String::as_str).ok_or(FwError::Malformed)
}

fn num<T: std::str::FromStr>(map: &HashMap<String, String>, key: &str) -> Result<T, FwError> {
    field(map, key)?.parse().map_err(|_| FwError::Malformed)
}

fn config_from(map: &HashMap<String, String>) -> Result<(DeviceConfig, RamFuseBank), FwError> {
    let cls_keys = key_list(field(map, "cls_keys")?)?;
    let cls_meas = key_list(field(map, "cls_meas")?)?;
    if cls_keys.len() != cls_meas.len() {
        return Err(FwError::BadConfig);
    }
    let pairs: Vec<([u8; 32], [u8; 32])> = cls_keys.into_iter().zip(cls_meas).collect();
    let cfg = DeviceConfig {
        heartbeat: HeartbeatPolicy {
            fleet_id: unhex_n(field(map, "fleet")?)?,
            authorities: AuthoritySet::new(&key_list(field(map, "hb_keys")?)?, num(map, "hb_t")?)?,
            max_period: num(map, "hb_max")?,
        },
        license_issuers: AuthoritySet::new(
            &key_list(field(map, "lic_keys")?)?,
            num(map, "lic_t")?,
        )?,
        release_authorities: AuthoritySet::new(
            &key_list(field(map, "rel_keys")?)?,
            num(map, "rel_t")?,
        )?,
        classifiers: ClassifierRegistry::new(&pairs)?,
        model_id: unhex_n(field(map, "model")?)?,
        pod_id: unhex_n(field(map, "pod")?)?,
        limits: SensorLimits::default(),
        boot_counter: num(map, "boot")?,
        fw_version: num(map, "fw")?,
        min_policy_version: num(map, "min_policy")?,
    };
    let fuses = RamFuseBank::new(num(map, "fuses")?, num(map, "burned")?);
    Ok((cfg, fuses))
}

fn bit(map: &HashMap<String, String>, key: &str) -> Result<bool, FwError> {
    Ok(num::<u8>(map, key)? != 0)
}

struct Sim {
    device: Option<Device>,
    now: u64,
}

fn sensor_readings(map: &HashMap<String, String>) -> Result<SensorReadings, FwError> {
    Ok(SensorReadings {
        mesh_ok: bit(map, "mesh")?,
        lid_closed: bit(map, "lid")?,
        light_dark: bit(map, "light")?,
        temp_mc: num(map, "temp_mc")?,
        volt_mv: num(map, "volt_mv")?,
        battery_mv: num(map, "battery_mv")?,
        main_power_ok: bit(map, "main")?,
    })
}

impl Sim {
    fn device(&mut self) -> Result<&mut Device, FwError> {
        self.device.as_mut().ok_or(FwError::NotProvisioned)
    }

    fn provision(&mut self, map: &HashMap<String, String>) -> Result<String, FwError> {
        let raw = unhex(field(map, "helper")?)?;
        if raw.len() != RESPONSE_BYTES + 32 {
            return Err(FwError::Malformed);
        }
        let mut helper = HelperData {
            offset: [0; RESPONSE_BYTES],
            check: [0; 32],
        };
        helper.offset.copy_from_slice(&raw[..RESPONSE_BYTES]);
        helper.check.copy_from_slice(&raw[RESPONSE_BYTES..]);
        let identity = unhex_n(field(map, "identity")?)?;
        let mut puf = SimulatedPuf::new(&identity, num(map, "noise_ppm")?, num(map, "noise_seed")?);
        let device = self.device()?;
        let id = device.provision(&mut puf, &helper)?;
        let public = device.attestation_public()?;
        Ok(format!(
            "OK device_id={} attest_pub={}",
            hex(&id),
            hex(&public)
        ))
    }

    fn status_line(&mut self) -> Result<String, FwError> {
        let s = self.device()?.status();
        Ok(format!(
            "OK state={:?} interlock={} budget={} deadline={} epoch={} fw={} counter={} cause={} zeroized={} awic_ctr={} log_ok={}",
            s.lifecycle,
            u8::from(s.interlock),
            s.remaining_pflop,
            s.deadline.map_or_else(|| "none".to_string(), |d| d.to_string()),
            s.epoch,
            s.fw_version,
            s.counter,
            s.cause,
            u8::from(s.zeroized),
            s.awic_ctr,
            u8::from(self.device()?.log_intact()),
        ))
    }

    /// Commands that deliver one quorum-signed message to the firmware.
    fn signed_message(&mut self, cmd: &str, message: &[u8]) -> Result<String, FwError> {
        match cmd {
            "HEARTBEAT" => {
                self.device()?.accept_heartbeat(message)?;
                self.status_line()
            }
            "LICENSE" => {
                self.device()?.install_license(message)?;
                self.status_line()
            }
            "FWUPDATE" => {
                let version = self.device()?.apply_firmware_update(message)?;
                Ok(format!("OK fw={version}"))
            }
            "WINDOW" => {
                let ticket = self.device()?.authorize_window(message)?;
                Ok(format!(
                    "OK window_seq={} start={} duration={}",
                    ticket.window_seq, ticket.start, ticket.duration_s
                ))
            }
            _ => Err(FwError::Malformed),
        }
    }

    fn handle(&mut self, line: &str) -> Result<String, FwError> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some((&cmd, args)) = parts.split_first() else {
            return Err(FwError::Malformed);
        };
        let map = kv(args);
        match cmd {
            "CONFIG" => {
                let (cfg, fuses) = config_from(&map)?;
                self.device = Some(SecureProcessor::boot(cfg, fuses, self.now)?);
                Ok("OK".into())
            }
            "ENROLL" => {
                let mut puf = SimulatedPuf::new(&unhex_n(field(&map, "identity")?)?, 0, 1);
                let helper = enroll(&mut puf, &unhex_n(field(&map, "seed")?)?);
                Ok(format!(
                    "OK helper={}{}",
                    hex(&helper.offset),
                    hex(&helper.check)
                ))
            }
            "PROVISION" => self.provision(&map),
            "TIME" => {
                let now: u64 = args
                    .first()
                    .ok_or(FwError::Malformed)?
                    .parse()
                    .map_err(|_| FwError::Malformed)?;
                self.now = now;
                self.device()?.set_time(now)?;
                Ok("OK".into())
            }
            "SENSORS" => {
                let readings = sensor_readings(&map)?;
                self.device()?.update_sensors(readings);
                Ok("OK".into())
            }
            "TICK" => {
                self.device()?.tick();
                self.status_line()
            }
            "HEARTBEAT" | "LICENSE" | "FWUPDATE" | "WINDOW" => {
                let message = unhex(args.first().ok_or(FwError::Malformed)?)?;
                self.signed_message(cmd, &message)
            }
            "SNAPSHOT" => {
                let (body, sig) = self.device()?.snapshot_report(
                    unhex_n(field(&map, "nonce")?)?,
                    unhex_n(field(&map, "digest")?)?,
                )?;
                Ok(format!("OK body={} sig={}", hex(&body), hex(&sig)))
            }
            "AUTHORIZE" => {
                let body = unhex(field(&map, "body")?)?;
                let sig: [u8; 64] = unhex_n(field(&map, "sig")?)?;
                let tokens = unhex(field(&map, "tokens")?)?;
                let ticket = self.device()?.authorize_batch(&body, &sig, &tokens)?;
                Ok(format!(
                    "OK ctr={} tag={}",
                    ticket.batch_ctr,
                    hex(&ticket.tag)
                ))
            }
            "CONSUME" => {
                let amount: u64 = args
                    .first()
                    .ok_or(FwError::Malformed)?
                    .parse()
                    .map_err(|_| FwError::Malformed)?;
                let left = self.device()?.consume_flops(amount)?;
                Ok(format!("OK budget={left}"))
            }
            "LOCATE" => {
                let (body, sig) = self.device()?.respond_location(
                    unhex_n(field(&map, "anchor")?)?,
                    unhex_n(field(&map, "nonce")?)?,
                )?;
                Ok(format!("OK body={} sig={}", hex(&body), hex(&sig)))
            }
            "SESSIONKEY" => Ok(format!(
                "OK key={}",
                hex(&self.device()?.awic_session_key()?)
            )),
            "STATUS" => self.status_line(),
            _ => Err(FwError::Malformed),
        }
    }
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut sim = Sim {
        device: None,
        now: 0,
    };
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "EXIT" {
            break;
        }
        let reply = match sim.handle(trimmed) {
            Ok(text) => text,
            Err(err) => format!("ERR {err}"),
        };
        if writeln!(stdout, "{reply}")
            .and_then(|()| stdout.flush())
            .is_err()
        {
            break;
        }
    }
}
