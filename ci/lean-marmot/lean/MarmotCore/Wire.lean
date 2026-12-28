import MarmotCore.Trace
import MarmotCore.Codec

namespace Marmot
open Codec

structure Request where
  current_tip_epoch : UInt64
  policy : ConvergencePolicy
  candidates : List BranchCandidate
  deriving Repr

-- A compact audit projection in branch-ID order. Fields already in the request
-- (digest, priority, committer, raw witnesses) are not transmitted twice.
abbrev ReportRow := Bytes × Bool × UInt64 × UInt64 × Bool × UInt64

structure Response where
  valid : Bool
  winner : Option Bytes
  runner : Option Bytes
  reason : UInt8
  rows : List ReportRow
  effects : UInt8
  deriving Repr

namespace Wire
def bytes : Codec Bytes := many byte

def priority : Codec CommitOrderingPriority :=
  bool.iso (· == .ordinary) (fun ordinary => if ordinary then .ordinary else .privileged)
    (by intro x; cases x <;> rfl)

def policy : Codec ConvergencePolicy :=
  (u64.pair (u64.pair (u64.pair u64))).iso
    (fun p => (p.max_rewind_commits, p.witness_quorum_senders_per_epoch,
      p.witness_quorum_epochs, p.max_witness_override_depth))
    (fun (r,s,e,d) => ⟨r,s,e,d⟩) (by intro p; rfl)

def witness : Codec AppWitness :=
  (u64.pair bytes).iso (fun w => (w.epoch,w.sender)) (fun (e,s) => ⟨e,s⟩) (by intro w; rfl)

def branch : Codec BranchCandidate :=
  (bytes.pair (u64.pair (u64.pair (priority.pair (bytes.pair (digest.pair (many witness))))))).iso
    (fun b => (b.id,b.fork_epoch,b.tip_epoch,b.tip_priority,b.tip_committer,b.tip_digest,b.app_witnesses))
    (fun (i,f,t,p,c,d,w) => ⟨i,f,t,p,c,d,w⟩) (by intro b; rfl)

def request : Codec Request :=
  (u64.pair (policy.pair (many branch))).iso
    (fun r => (r.current_tip_epoch,r.policy,r.candidates))
    (fun (t,p,cs) => ⟨t,p,cs⟩) (by intro r; rfl)

def row : Codec ReportRow :=
  bytes.pair (bool.pair (u64.pair (u64.pair (bool.pair u64))))

def response : Codec Response :=
  (bool.pair (bytes.optional.pair (bytes.optional.pair (byte.pair (row.many.pair byte))))).iso
    (fun r => (r.valid,r.winner,r.runner,r.reason,r.rows,r.effects))
    (fun (v,w,r,k,rs,e) => ⟨v,w,r,k,rs,e⟩) (by intro r; rfl)

end Wire

def encode := Wire.request.encode
def decode := Wire.request.decode

theorem codec_roundtrip (x : Request) : decode (encode x) = .ok x :=
  Wire.request.roundtrip x

theorem response_roundtrip (y : Response) : Wire.response.decode (Wire.response.encode y) = .ok y :=
  Wire.response.roundtrip y

/-- Like convergence.rs the raw selector can be called even on invalid policy.
    Expose validation independently for differential testing, and suppress effects.
    Reason 0 means no comparison, 1..6 name the first decisive rule, 7 an exact tie.
    Effect bits request persistence (1) and signing (2) of the decision. -/
def evaluate (req : Request) : Response :=
  let valid := match req.policy.validate with | .ok _ => true | .error _ => false
  let audit := selectCanonicalBranchTraced req.current_tip_epoch req.candidates req.policy
  let runner := audit.rule_trace.head?.map (·.other_branch_id)
  let reason := if runner.isNone then 0 else UInt8.ofNat (audit.rule_trace.findIdx (·.decisive) + 1)
  let rows := audit.candidates.map fun e =>
    (e.branch.id, e.eligible, UInt64.ofNat e.score.valid_commit_depth,
      UInt64.ofNat e.score.effective_commit_depth, e.score.witness_quorum_met,
      UInt64.ofNat e.score.app_witness_score)
  let effects := if valid && audit.selected_branch_id.isSome then 3 else 0
  ⟨valid, audit.selected_branch_id, runner, reason, rows, effects⟩

@[export marmot_lean_step]
def step (input : ByteArray) : ByteArray :=
  match decode input with
  | .error _ => [0xee].toByteArray
  | .ok req => Wire.response.encode (evaluate req)

theorem step_roundtrip (req : Request) :
    Wire.response.decode (step (encode req)) = .ok (evaluate req) := by
  simp only [step, codec_roundtrip, response_roundtrip]

theorem invalid_policy_no_effects (req : Request) (h : req.policy.validate ≠ .ok ()) :
    (evaluate req).effects = 0 := by
  cases hv : req.policy.validate with
  | error _ => simp [evaluate, hv]
  | ok x => exact False.elim (h hv)

end Marmot
