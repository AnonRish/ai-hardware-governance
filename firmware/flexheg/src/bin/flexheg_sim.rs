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
//! Annex C extensions (ARCHITECTURE.md §9.2). `CONFIG` accepts the optional keys `mode=<0|1|2>`
//! `lease_profile=<1|2|3> lease_keys=<hex32,..> lease_t=<n>`; without `mode` the device is the legacy
//! (quorum-brick) device and every original command behaves exactly as before.
//!
//! ```text
//! LEASE <hex>                                   -> OK auth_id= remaining= quota= gate=<hex ACG1>
//! SUSPEND <hex>                                 -> OK order_id= article=
//! RUN class=<u8> ckpt=<hex32> cycles=<u64>      -> OK executed= elapsed= remaining= quota=
//! RECEIPT body=<hex RCP1> tag=<hex32>           -> OK sig=<hex>
//! GATEKEY                                       -> OK key=<hex32> floor=<u64> ruleset=<u32>
//! TELKEY                                        -> OK key=<hex32>
//! REBOOT boot=<u64>                             -> OK  (power cycle: fuses and the NV store survive)
//! NVFAULT                                       -> OK  (the next NV-store commit fails)
//! FLOPTIER flop=<u128> post=<0|1>               -> OK tier=<name>
//! H100E chip_hours=<u128> ratio_centi=<u128>    -> OK centi=<u128>
//! ```
//!
//! `SESSIONKEY`, `GATEKEY` and `TELKEY` model the in-enclosure key bus from the key manager to the AWIC
//! `mac_key` port and to the `cycle_guard_top` key port so end-to-end tests can drive the RTL; on hardware
//! that bus is never host-visible. `GATEKEY` also returns the persisted floors the gate must load before it
//! locks. `REBOOT` models a power cycle: RAM (keys, the running lease) is lost, the OTP fuse bank and the
//! rollback-protected lease store survive, and secure boot runs again with a strictly larger boot counter
//! (`PROVISION` then re-derives the keys from the PUF). `NVFAULT` injects a store failure.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use flexheg_fw::counter::RamFuseBank;
use flexheg_fw::flops::{classify, h100e_centi_hours};
use flexheg_fw::heartbeat::HeartbeatPolicy;
use flexheg_fw::lease::{EnforcementMode, KeyProfile, LeaseAuthority};
use flexheg_fw::nvstore::RamLeaseStore;
use flexheg_fw::puf::{enroll, HelperData, SimulatedPuf, RESPONSE_BYTES};
use flexheg_fw::quorum::AuthoritySet;
use flexheg_fw::tamper::{SensorLimits, SensorReadings};
use flexheg_fw::ticket::ClassifierRegistry;
use flexheg_fw::{DeviceConfig, FwError, SecureProcessor};

type Device = SecureProcessor<RamFuseBank, RamLeaseStore>;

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

fn lease_config(
    map: &HashMap<String, String>,
) -> Result<(EnforcementMode, Option<LeaseAuthority>), FwError> {
    let Some(mode_text) = map.get("mode") else {
        return Ok((EnforcementMode::LegacyQuorumBrick, None));
    };
    let mode = EnforcementMode::from_u8(mode_text.parse().map_err(|_| FwError::Malformed)?)
        .map_err(|_| FwError::BadConfig)?;
    if !mode.uses_leases() {
        return Ok((mode, None));
    }
    let profile =
        KeyProfile::from_u8(num(map, "lease_profile")?).map_err(|_| FwError::BadConfig)?;
    let keys = key_list(field(map, "lease_keys")?)?;
    let authority = LeaseAuthority::new(profile, AuthoritySet::new(&keys, num(map, "lease_t")?)?)?;
    Ok((mode, Some(authority)))
}

fn config_from(map: &HashMap<String, String>) -> Result<(DeviceConfig, RamFuseBank), FwError> {
    let cls_keys = key_list(field(map, "cls_keys")?)?;
    let cls_meas = key_list(field(map, "cls_meas")?)?;
    if cls_keys.len() != cls_meas.len() {
        return Err(FwError::BadConfig);
    }
    let pairs: Vec<([u8; 32], [u8; 32])> = cls_keys.into_iter().zip(cls_meas).collect();
    let (mode, lease_authority) = lease_config(map)?;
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
        mode,
        lease_authority,
    };
    let fuses = RamFuseBank::new(num(map, "fuses")?, num(map, "burned")?);
    Ok((cfg, fuses))
}

fn bit(map: &HashMap<String, String>, key: &str) -> Result<bool, FwError> {
    Ok(num::<u8>(map, key)? != 0)
}

struct Sim {
    device: Option<Device>,
    cfg: Option<DeviceConfig>,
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

    /// Power cycle (see the module documentation).
    fn reboot(&mut self, map: &HashMap<String, String>) -> Result<String, FwError> {
        let boot: u64 = num(map, "boot")?;
        let mut cfg = self.cfg.clone().ok_or(FwError::NotProvisioned)?;
        if boot <= cfg.boot_counter {
            return Err(FwError::Rollback); // the boot counter is monotonic
        }
        let device = self.device.take().ok_or(FwError::NotProvisioned)?;
        let (fuses, store) = device.power_off();
        cfg.boot_counter = boot;
        self.cfg = Some(cfg.clone());
        self.device = Some(SecureProcessor::boot(cfg, fuses, store, self.now)?);
        Ok("OK".into())
    }

    fn status_line(&mut self) -> Result<String, FwError> {
        let s = self.device()?.status();
        let l = s.lease;
        Ok(format!(
            "OK state={:?} interlock={} budget={} deadline={} epoch={} fw={} counter={} cause={} zeroized={} awic_ctr={} log_ok={} \
             mode={} lease_auth={} lease_remaining={} lease_quota={} lease_mask={} ruleset={} replay_hwm={} suspended={} \
             min_auth={} gate_floor={} fw_wiped={} fuse_burned={}",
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
            l.mode as u8,
            l.authorization_id,
            l.remaining_cycles,
            l.quota_cycles,
            l.workload_mask,
            l.ruleset_version,
            l.replay_hwm,
            u8::from(l.suspended),
            l.min_authorization_id,
            l.gate_floor,
            u8::from(l.fw_wiped),
            u8::from(l.fuse_burned),
        ))
    }

    /// Annex C / VCAD / accounting commands (see the module documentation).
    fn lease_command(
        &mut self,
        cmd: &str,
        args: &[&str],
        map: &HashMap<String, String>,
    ) -> Result<String, FwError> {
        match cmd {
            "LEASE" => {
                let message = unhex(args.first().ok_or(FwError::Malformed)?)?;
                let gate = self.device()?.install_lease(&message)?;
                let l = self.device()?.status().lease;
                Ok(format!(
                    "OK auth_id={} remaining={} quota={} gate={}",
                    l.authorization_id,
                    l.remaining_cycles,
                    l.quota_cycles,
                    hex(&gate)
                ))
            }
            "SUSPEND" => {
                let message = unhex(args.first().ok_or(FwError::Malformed)?)?;
                let order = self.device()?.apply_suspension(&message)?;
                Ok(format!(
                    "OK order_id={} article={}",
                    order.order_id, order.article
                ))
            }
            "RUN" => {
                let ckpt: [u8; 32] = unhex_n(field(map, "ckpt")?)?;
                let out =
                    self.device()?
                        .run_cycles(num(map, "class")?, &ckpt, num(map, "cycles")?)?;
                let l = self.device()?.status().lease;
                Ok(format!(
                    "OK executed={} elapsed={} remaining={} quota={}",
                    out.executed, out.elapsed, l.remaining_cycles, l.quota_cycles
                ))
            }
            "RECEIPT" => {
                let body = unhex(field(map, "body")?)?;
                let tag: [u8; 32] = unhex_n(field(map, "tag")?)?;
                let sig = self.device()?.countersign_receipt(&body, &tag)?;
                Ok(format!("OK sig={}", hex(&sig)))
            }
            "GATEKEY" => {
                let gate = self.device()?.gate_provisioning()?;
                Ok(format!(
                    "OK key={} floor={} ruleset={}",
                    hex(&gate.key),
                    gate.replay_floor,
                    gate.ruleset_floor
                ))
            }
            "TELKEY" => Ok(format!("OK key={}", hex(&self.device()?.telemetry_key()?))),
            "REBOOT" => self.reboot(map),
            "NVFAULT" => {
                self.device()?.lease_store_mut().fail_next_commit();
                Ok("OK".into())
            }
            "FLOPTIER" => {
                let flop: u128 = num(map, "flop")?;
                Ok(format!("OK tier={:?}", classify(flop, bit(map, "post")?)))
            }
            "H100E" => {
                let centi = h100e_centi_hours(num(map, "chip_hours")?, num(map, "ratio_centi")?)?;
                Ok(format!("OK centi={centi}"))
            }
            _ => Err(FwError::Malformed),
        }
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
                self.cfg = Some(cfg.clone());
                self.device = Some(SecureProcessor::boot(
                    cfg,
                    fuses,
                    RamLeaseStore::new(),
                    self.now,
                )?);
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
            _ => self.lease_command(cmd, args, &map),
        }
    }
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut sim = Sim {
        device: None,
        cfg: None,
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
