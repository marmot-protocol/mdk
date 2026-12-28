// The algorithm and priority declaration are read directly from the reference tree.
// This adapter only parses/serializes the projection in WIRE.md.
extern crate self as cgka_traits;
pub mod engine {
    use serde::{Deserialize, Serialize};
    include!(concat!(env!("OUT_DIR"), "/priority.rs"));
}
include!(concat!(env!("OUT_DIR"), "/module.rs"));
use convergence::*;
use engine::CommitOrderingPriority;
use std::io::{self, Read, Write};

struct Input<'a>(&'a [u8]);
impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let v = self.0[0];
        self.0 = &self.0[1..];
        v
    }
    fn flag(&mut self) -> bool {
        match self.byte() {
            0 => false,
            1 => true,
            _ => panic!("bad tag"),
        }
    }
    fn fixed<const N: usize>(&mut self) -> [u8; N] {
        let (x, rest) = self.0.split_at(N);
        self.0 = rest;
        x.try_into().unwrap()
    }
    fn num(&mut self) -> u64 {
        u64::from_le_bytes(self.fixed())
    }
    fn list<T>(&mut self, f: impl Fn(&mut Self) -> T) -> Vec<T> {
        let mut v = Vec::new();
        while self.flag() {
            v.push(f(self));
        }
        v
    }
    fn bytes(&mut self) -> Vec<u8> {
        self.list(Self::byte)
    }
    fn branch(&mut self) -> BranchCandidate {
        BranchCandidate {
            id: String::from_utf8(self.bytes()).unwrap(),
            fork_epoch: self.num(),
            tip_epoch: self.num(),
            tip_priority: if self.flag() {
                CommitOrderingPriority::Ordinary
            } else {
                CommitOrderingPriority::Privileged
            },
            tip_committer: self.bytes(),
            tip_digest: self.fixed(),
            app_witnesses: self.list(|r| AppWitness {
                epoch: r.num(),
                sender: r.bytes(),
            }),
        }
    }
}
fn id(out: &mut Vec<u8>, v: &str) {
    for b in v.bytes() {
        out.extend([1, b]);
    }
    out.push(0);
}
fn step(mut r: Input, out: &mut Vec<u8>) {
    let tip = r.num();
    let p = ConvergencePolicy {
        max_rewind_commits: r.num(),
        witness_quorum_senders_per_epoch: r.num().try_into().unwrap(),
        witness_quorum_epochs: r.num().try_into().unwrap(),
        max_witness_override_depth: r.num(),
    };
    let cs = r.list(Input::branch);
    assert!(r.0.is_empty());
    let valid = p.validate().is_ok();
    let audit = select_canonical_branch_traced(tip, &cs, &p);
    // Check the untraced method too during conformance, outside timed runs.
    if cfg!(debug_assertions) || cfg!(test) || option_env!("CHECK_SELECTOR").is_some() {
        assert_eq!(
            select_canonical_branch(tip, &cs, &p).map(|x| &x.id),
            audit.selected_branch_id.as_ref()
        );
    }
    let winner = audit.selected_branch_id.as_ref();
    let runner = audit.rule_trace.first().map(|x| &x.other_branch_id);
    out.push(valid as u8);
    for v in [winner, runner] {
        out.push(v.is_some() as u8);
        if let Some(s) = v {
            id(out, s);
        }
    }
    out.push(if runner.is_none() {
        0
    } else {
        assert_eq!(audit.rule_trace.len(), 6);
        1 + audit
            .rule_trace
            .iter()
            .position(|x| x.decisive)
            .unwrap_or(6) as u8
    });
    for e in audit.candidates {
        out.push(1);
        id(out, &e.branch_id);
        out.push(e.eligible as u8);
        out.extend(e.score.valid_commit_depth.to_le_bytes());
        out.extend(e.score.effective_commit_depth.to_le_bytes());
        out.push(e.score.witness_quorum_met as u8);
        out.extend((e.score.app_witness_score as u64).to_le_bytes());
    }
    out.extend([0, if valid && winner.is_some() { 3 } else { 0 }]);
}
fn main() -> io::Result<()> {
    assert_eq!(usize::BITS, 64);
    let mut input = io::BufReader::with_capacity(65536, io::stdin().lock());
    let mut output = io::BufWriter::with_capacity(65536, io::stdout().lock());
    let mut data = [0u8; 65536];
    let mut result = Vec::new();
    let mut prefix = [0u8; 4];
    while input.read(&mut prefix[..1])? != 0 {
        input.read_exact(&mut prefix[1..])?;
        let frame = &mut data[..u32::from_le_bytes(prefix) as usize];
        input.read_exact(frame)?;
        result.clear();
        step(Input(frame), &mut result);
        output.write_all(&(result.len() as u32).to_le_bytes())?;
        output.write_all(&result)?;
    }
    output.flush()?;
    let status = std::fs::read_to_string("/proc/self/status")?;
    eprintln!(
        "{}",
        status.lines().find(|x| x.starts_with("VmHWM:")).unwrap()
    );
    Ok(())
}
