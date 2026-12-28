import Next.Cursor
namespace Next
open Marmot
attribute [local instance] lexOrd

def scored (cs : List BranchCandidate) (p : ConvergencePolicy) : List Scored :=
  cs.map fun b => (b,b.score p)

def cachedWinner (tip : UInt64) (xs : List Scored) (p : ConvergencePolicy) :=
  bestScored (xs.filter fun x => isBranchEligible tip x.1 p)

theorem same_selection (tip : UInt64) (cs : List BranchCandidate) (p : ConvergencePolicy) :
    (cachedWinner tip (scored cs p) p).map Prod.fst = selectCanonicalBranch tip cs p := by
  unfold cachedWinner scored selectCanonicalBranch eligibleScored
  congr 2
  induction cs with
  | nil => rfl
  | cons c cs ih => cases h : isBranchEligible tip c p <;> simp [h,ih]

def reason (a b : BranchScore) : UInt8 :=
  if a.effective_commit_depth != b.effective_commit_depth then 1
  else if a.witness_quorum_met != b.witness_quorum_met then 2
  else if a.app_witness_score != b.app_witness_score then 3
  else if a.tip_priority != b.tip_priority then 4
  else if a.tip_committer != b.tip_committer then 5
  else if a.tip_digest.val != b.tip_digest.val then 6
  else 7

def report (tip : UInt64) (p : ConvergencePolicy) (x : Scored) : ReportRow :=
  (x.1.id, isBranchEligible tip x.1 p, UInt64.ofNat x.2.valid_commit_depth,
    UInt64.ofNat x.2.effective_commit_depth,x.2.witness_quorum_met,UInt64.ofNat x.2.app_witness_score)

def evaluateScored (q : Request) (xs : List Scored) : Response :=
  let p := q.policy
  let tip := q.current_tip_epoch
  let ok := match p.validate with | .ok _ => true | .error _ => false
  let best := cachedWinner tip xs p
  let ordered := xs.mergeSort fun a b => (compare a.1.id b.1.id).isLE
  let runner := best.bind fun w => bestScored <| ordered.filter fun y =>
    isBranchEligible tip y.1 p && y.1.id != w.1.id
  let why := match best, runner with
    | some a, some b => reason a.2 b.2
    | _,_ => 0
  ⟨ok,best.map (·.1.id),runner.map (·.1.id),why,ordered.map (report tip p),
    if ok && best.isSome then 3 else 0⟩

def evaluateFast (q : Request) := evaluateScored q (scored q.candidates q.policy)

theorem same_winner (q : Request) :
    (evaluateFast q).winner =
      (selectCanonicalBranch q.current_tip_epoch q.candidates q.policy).map (·.id) := by
  rw [← same_selection]
  simp [evaluateFast, evaluateScored, Function.comp_def]

theorem same_effects (q : Request) : (evaluateFast q).effects = (evaluate q).effects := by
  simp [evaluateFast, evaluateScored, evaluate, selectCanonicalBranchTraced, ← same_selection]
  cases q.policy.validate <;> rfl

def run (f : Request → Response) (b : ByteArray) : ByteArray :=
  match Cursor.request.decode b with
  | .error _ => ⟨#[0xee]⟩
  | .ok q => Cursor.response.encode (f q)

@[export next_cursor_step]
def cursorStep (b : ByteArray) : ByteArray := run evaluate b

@[export next_cached_step]
def cachedStep (b : ByteArray) : ByteArray :=
  match Marmot.decode b with
  | .error _ => ⟨#[0xee]⟩
  | .ok q => Wire.response.encode (evaluateFast q)

@[export next_fast_step]
def fastStep (b : ByteArray) : ByteArray := run evaluateFast b

@[export next_read]
def justRead (b : ByteArray) : ByteArray :=
  match Cursor.request.decode b with
  | .error _ => ByteArray.empty
  | .ok q => ⟨#[1,0,0,0,0,UInt8.ofNat q.candidates.length]⟩

theorem fast_step_roundtrip (q : Request) :
    Wire.response.decode (fastStep (encode q)) = .ok (evaluateFast q) := by
  simp only [fastStep, run, encode, Cursor.decode_eq, Cursor.encode_eq, Codec.roundtrip]

theorem fast_invalid_no_effects (q : Request) (h : q.policy.validate ≠ .ok ()) :
    (evaluateFast q).effects = 0 := by
  rw [same_effects]
  exact invalid_policy_no_effects q h

end Next
