import MarmotCore.Convergence

namespace Marmot
attribute [local instance] lexOrd

structure CandidateEvaluation where
  branch : BranchCandidate
  eligible : Bool
  rejection_reasons : List String
  score : BranchScore
  deriving Repr

structure RuleEvaluation where
  rule_name : String
  winner_branch_id : Bytes
  other_branch_id : Bytes
  winner_value : String
  other_value : String
  decisive : Bool
  deriving Repr

structure BranchSelectionTrace where
  selected_branch_id : Option Bytes
  candidates : List CandidateEvaluation
  rule_trace : List RuleEvaluation
  losing_branch_ids : List Bytes
  deriving Repr

def hexBytes (b : Bytes) : String :=
  let digit := fun (n : Nat) => Char.ofNat (if n < 10 then 48+n else 87+n)
  String.ofList (b.flatMap fun x => [digit (x.toNat / 16), digit (x.toNat % 16)])

def buildRuleTrace (a b : BranchScore) (winner other : Bytes) : List RuleEvaluation :=
  let rows : List (String × String × String) := [
    ("effective_commit_depth", toString a.effective_commit_depth, toString b.effective_commit_depth),
    ("witness_quorum_met", toString a.witness_quorum_met, toString b.witness_quorum_met),
    ("app_witness_score", toString a.app_witness_score, toString b.app_witness_score),
    ("tip_priority", tipPriorityStr a.tip_priority, tipPriorityStr b.tip_priority),
    ("tip_committer", hexBytes a.tip_committer, hexBytes b.tip_committer),
    ("tip_digest", hexBytes a.tip_digest.val, hexBytes b.tip_digest.val)]
  let rec mark (decided : Bool) : List (String × String × String) → List RuleEvaluation
    | [] => []
    | (name,x,y) :: rest =>
      let decisive := !decided && x != y
      ⟨name,winner,other,x,y,decisive⟩ :: mark (decided || decisive) rest
  mark false rows

/-- Preserve input order for ties. Stable ID order determines the runner-up.
    As in Rust, the audit contract assumes unique IDs. -/
def selectCanonicalBranchTraced (tip : UInt64) (cs : List BranchCandidate)
    (p : ConvergencePolicy) : BranchSelectionTrace :=
  let selected := selectCanonicalBranch tip cs p
  let selectedId := selected.map (·.id)
  let ordered := cs.mergeSort (fun a b => (compare a.id b.id).isLE)
  let evaluations := ordered.map fun b =>
    let ws := b.app_witnesses.mergeSort fun x y => (compare (witnessKey x) (witnessKey y)).isLE
    let eligible := isBranchEligible tip b p
    CandidateEvaluation.mk {b with app_witnesses := ws} eligible
      (if eligible then [] else ["beyond_rewind_horizon"]) (b.score p)
  let rules := match selected with
    | none => []
    | some w =>
      let others := evaluations.filterMap fun e =>
        if e.eligible && e.branch.id != w.id then some (e.branch, e.score) else none
      match bestScored others with
      | none => []
      | some (r, s) => buildRuleTrace (w.score p) s w.id r.id
  let losers := (evaluations.map (·.branch.id)).filter fun id => some id != selectedId
  ⟨selectedId, evaluations, rules, losers⟩

end Marmot
