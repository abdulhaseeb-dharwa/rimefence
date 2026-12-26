//! Tetragon event to core event.

use rimefence_core::event::{Action, Event};

use crate::kube;
use crate::pb::{self, get_events_response::Event as Kind, kprobe_argument::Arg};

/// Maps one Tetragon response. Returns `None` for events that are not a
/// pod's behaviour (exits, host processes, rate-limit notices).
pub fn map(resp: &pb::GetEventsResponse) -> Option<Event> {
    let (process, action) = match resp.event.as_ref()? {
        Kind::ProcessExec(e) => (e.process.as_ref()?, exec_action(e)),
        Kind::ProcessKprobe(k) => (k.process.as_ref()?, kprobe_action(k)),
        Kind::ProcessTracepoint(t) => (t.process.as_ref()?, unknown("process_tracepoint")),
        Kind::ProcessUprobe(u) => (u.process.as_ref()?, unknown("process_uprobe")),
        Kind::ProcessLsm(l) => (l.process.as_ref()?, unknown("process_lsm")),
        Kind::ProcessUsdt(u) => (u.process.as_ref()?, unknown("process_usdt")),
        Kind::ProcessLoader(l) => (l.process.as_ref()?, unknown("process_loader")),
        Kind::ProcessExit(_) | Kind::ProcessThrottle(_) => return None,
        Kind::Test(_) | Kind::RateLimitInfo(_) => return None,
    };
    let facts = kube::facts(process.pod.as_ref()?);
    Some(Event {
        time: time_text(resp.time.as_ref()),
        workload: facts.key,
        pod: facts.pod,
        prior: facts.prior,
        action,
    })
}

fn unknown(name: &str) -> Action {
    Action::Unknown { name: name.into() }
}

fn exec_action(e: &pb::ProcessExec) -> Action {
    let binary = e
        .process
        .as_ref()
        .map(|p| p.binary.clone())
        .unwrap_or_default();
    let parent = e
        .parent
        .as_ref()
        .map(|p| p.binary.clone())
        .unwrap_or_default();
    Action::ProcessStart { binary, parent }
}

/// File and connect hooks become modelled actions; any other hook is unknown.
fn kprobe_action(k: &pb::ProcessKprobe) -> Action {
    for arg in k.args.iter().filter_map(|a| a.arg.as_ref()) {
        match arg {
            Arg::FileArg(f) => {
                return Action::FileOpen {
                    path: f.path.clone(),
                };
            }
            Arg::PathArg(p) => {
                return Action::FileOpen {
                    path: p.path.clone(),
                };
            }
            Arg::SockArg(s) => return connect(&s.daddr, s.dport),
            Arg::SockaddrArg(s) => return connect(&s.addr, s.port),
            _ => {}
        }
    }
    unknown(&format!("kprobe:{}", k.function_name))
}

fn connect(addr: &str, port: u32) -> Action {
    match u16::try_from(port) {
        Ok(port) => Action::NetConnect {
            addr: addr.into(),
            port,
        },
        Err(_) => unknown("kprobe:bad_port"),
    }
}

fn time_text(ts: Option<&pbjson_types::Timestamp>) -> String {
    ts.and_then(|t| serde_json::to_value(t).ok())
        .and_then(|v| v.as_str().map(crate::record::trim_time))
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "map_tests.rs"]
mod tests;
