import Std.Data.ExtTreeSet.Lemmas

/- Executable port of cgka-engine/src/convergence.rs. The input is already
   authenticated and materialized. No clock, MLS parser, storage, or IO. -/
namespace Marmot
open Std
attribute [local instance] lexOrd

abbrev Bytes := List UInt8
abbrev Digest := { b : Bytes // b.length = 32 }

inductive CommitOrderingPriority where
  | privileged
  | ordinary
  deriving BEq, DecidableEq, Repr

def tipPriorityStr : CommitOrderingPriority → String
  | .privileged => "privileged"
  | .ordinary => "ordinary"

structure ConvergencePolicy where
  max_rewind_commits : UInt64 := 5
  witness_quorum_senders_per_epoch : UInt64 := 2
  witness_quorum_epochs : UInt64 := 1
  max_witness_override_depth : UInt64 := 1
  deriving Repr

inductive PolicyError where
  | witnessOverrideExceedsRewind (overrideDepth rewind : UInt64)
  deriving Repr

def ConvergencePolicy.validate (p : ConvergencePolicy) : Except PolicyError Unit :=
  if p.max_witness_override_depth ≤ p.max_rewind_commits then .ok ()
  else .error (.witnessOverrideExceedsRewind p.max_witness_override_depth p.max_rewind_commits)

theorem policy_validate_iff (p : ConvergencePolicy) :
    p.validate = .ok () ↔ p.max_witness_override_depth ≤ p.max_rewind_commits := by
  unfold ConvergencePolicy.validate
  split <;> simp_all

structure AppWitness where
  epoch : UInt64
  sender : Bytes
  deriving Repr

structure BranchCandidate where
  id : Bytes -- Rust String as UTF-8 bytes, compared bytewise
  fork_epoch : UInt64
  tip_epoch : UInt64
  tip_priority : CommitOrderingPriority
  tip_committer : Bytes
  tip_digest : Digest
  app_witnesses : List AppWitness
  deriving Repr

structure BranchScore where
  valid_commit_depth : Nat
  effective_commit_depth : Nat
  witness_quorum_met : Bool
  app_witness_score : Nat
  tip_priority : CommitOrderingPriority
  tip_committer : Bytes
  tip_digest : Digest
  deriving Repr

abbrev EpochCounts := List (UInt64 × Nat)

def witnessKey (w : AppWitness) := (w.epoch, w.sender)

def addKey (acc : EpochCounts) (k : UInt64 × Bytes) : EpochCounts :=
  match acc with
  | [] => [(k.1, 1)]
  | (e, n) :: rest =>
    if k.1 == e then (e, n+1) :: rest else (k.1, 1) :: acc

/-- Group a sorted set of distinct pairs. Only cardinalities are observed. -/
def witnessesByEpoch (ws : List AppWitness) : EpochCounts :=
  let keys := ExtTreeSet.ofList (ws.map witnessKey) compare
  keys.toList.foldl addKey []

def witnessQuorumMet (groups : EpochCounts) (p : ConvergencePolicy) : Bool :=
  let senders := p.witness_quorum_senders_per_epoch.toNat
  let epochs := p.witness_quorum_epochs.toNat
  senders != 0 && epochs != 0 && decide (epochs ≤ groups.countP (fun g => decide (senders ≤ g.2)))

def witnessDepthBoost (met : Bool) (p : ConvergencePolicy) : Nat :=
  if met then p.max_witness_override_depth.toNat else 0

def appWitnessScore (groups : EpochCounts) (p : ConvergencePolicy) : Nat :=
  groups.foldl (fun total g => total + min g.2 p.witness_quorum_senders_per_epoch.toNat) 0

def BranchCandidate.score (b : BranchCandidate) (p : ConvergencePolicy) : BranchScore :=
  let groups := witnessesByEpoch b.app_witnesses
  let met := witnessQuorumMet groups p
  let raw := b.tip_epoch.toNat - b.fork_epoch.toNat
  ⟨raw, min (2^64-1) (raw + witnessDepthBoost met p), met,
    appWitnessScore groups p, b.tip_priority, b.tip_committer, b.tip_digest⟩

def isBranchEligible (tip : UInt64) (b : BranchCandidate) (p : ConvergencePolicy) : Bool :=
  decide (tip.toNat - b.fork_epoch.toNat ≤ p.max_rewind_commits.toNat)

theorem witness_boost_bounded (b : BranchCandidate) (p : ConvergencePolicy)
    (hp : p.validate = .ok ()) :
    (b.score p).effective_commit_depth ≤ (b.score p).valid_commit_depth + p.max_rewind_commits.toNat := by
  have bound := (policy_validate_iff p).mp hp
  apply Nat.le_trans (Nat.min_le_right _ _)
  apply Nat.add_le_add_left
  unfold witnessDepthBoost
  split
  · exact UInt64.le_iff_toNat_le.mp bound
  · exact Nat.zero_le _

/-- Extensionality handles any permutation, insertion position and multiplicity. -/
theorem witnesses_ext (xs ys : List AppWitness) (h : ∀ w, w ∈ xs ↔ w ∈ ys) :
    witnessesByEpoch xs = witnessesByEpoch ys := by
  have he : ExtTreeSet.ofList (xs.map witnessKey) compare =
      ExtTreeSet.ofList (ys.map witnessKey) compare := by
    apply ExtTreeSet.ext_mem
    intro k
    simp only [ExtTreeSet.mem_ofList, List.contains_iff_mem, List.mem_map, h]
  unfold witnessesByEpoch
  rw [he]

theorem duplicate_witness_idempotent (b : BranchCandidate) (p : ConvergencePolicy)
    (w : AppWitness) (left right : List AppWitness)
    (splitAt : b.app_witnesses = left ++ right) (present : w ∈ b.app_witnesses) :
    ({ b with app_witnesses := left ++ w :: right } : BranchCandidate).score p = b.score p := by
  have he : witnessesByEpoch (left ++ w :: right) = witnessesByEpoch b.app_witnesses := by
    apply witnesses_ext
    intro x
    rw [splitAt] at present ⊢
    simp only [List.mem_append, List.mem_cons] at *
    grind
  simp only [BranchCandidate.score, he]

-- Rust's comparison ignores diagnostic raw depth. Saturation can make
-- distinct raw depths tie, so antisymmetry belongs to the *decision key*.
def BranchScore.high (s : BranchScore) :=
  (s.effective_commit_depth, s.witness_quorum_met, s.app_witness_score)
def BranchScore.low (s : BranchScore) :=
  (s.tip_priority == .ordinary, s.tip_committer, s.tip_digest.val)
def BranchScore.key (s : BranchScore) := (s.high, s.low)

def compareScores : BranchScore → BranchScore → Ordering :=
  compareLex (compareOn BranchScore.high) (fun a b => compareOn BranchScore.low b a)

instance scoreOrder : TransCmp compareScores := by
  unfold compareScores
  infer_instance

theorem score_cmp_eq (a b : BranchScore) :
    compareScores a b = .eq ↔ a.key = b.key := by
  simp only [compareScores, compareLex, compareOn, Ordering.then_eq_eq,
    LawfulEqOrd.compare_eq_iff_eq, BranchScore.key, Prod.mk.injEq]
  exact and_congr_right fun _ => eq_comm

theorem score_cmp_strict_total_order (a b c : BranchScore) :
    (compareScores a b = .lt → compareScores b c = .lt → compareScores a c = .lt) ∧
    (compareScores a b = .lt ↔ compareScores b a = .gt) ∧
    ((compareScores a b).isLE → (compareScores b a).isLE → a.key = b.key) ∧
    (compareScores a b = .lt ∨ a.key = b.key ∨ compareScores b a = .lt) := by
  refine ⟨TransCmp.lt_trans, OrientedCmp.gt_iff_lt.symm, fun h k =>
    (score_cmp_eq a b).mp (OrientedCmp.isLE_antisymm h k), ?_⟩
  rw [← score_cmp_eq, ← OrientedCmp.gt_iff_lt (a := a) (b := b)]
  cases compareScores a b <;> simp

abbrev Scored := BranchCandidate × BranchScore

/-- Rightmost maximum, including exact ties as in Rust Iterator::max_by. -/
def bestScored : List Scored → Option Scored
  | [] => none
  | x :: xs =>
    match bestScored xs with
    | none => some x
    | some y => if (compareScores x.2 y.2).isLE then some y else some x

def eligibleScored (tip : UInt64) (cs : List BranchCandidate) (p : ConvergencePolicy) :=
  (cs.filter (fun b => isBranchEligible tip b p)).map (fun b => (b, b.score p))

def selectCanonicalBranch (tip : UInt64) (cs : List BranchCandidate) (p : ConvergencePolicy) :=
  (bestScored (eligibleScored tip cs p)).map Prod.fst

theorem best_spec (xs : List Scored) :
    match bestScored xs with
    | none => xs = []
    | some w => w ∈ xs ∧ ∀ x ∈ xs, (compareScores x.2 w.2).isLE := by
  induction xs with
  | nil => simp [bestScored]
  | cons a xs ih =>
    rw [bestScored]
    cases h : bestScored xs with
    | none =>
      rw [h] at ih
      change xs = [] at ih
      subst xs
      simp [ReflCmp.compare_self]
    | some w =>
      rw [h] at ih
      change w ∈ xs ∧ ∀ x ∈ xs, (compareScores x.2 w.2).isLE at ih
      change match (if (compareScores a.2 w.2).isLE then some w else some a) with
        | none => a :: xs = []
        | some z => z ∈ a :: xs ∧ ∀ x ∈ a :: xs, (compareScores x.2 z.2).isLE
      by_cases le : (compareScores a.2 w.2).isLE
      · rw [if_pos le]
        exact ⟨List.mem_cons_of_mem _ ih.1, fun x hx => by
          rcases List.mem_cons.mp hx with rfl | hx
          · exact le
          · exact ih.2 x hx⟩
      · rw [if_neg le]
        have rev : (compareScores w.2 a.2).isLE :=
          Ordering.isLE_of_eq_lt (OrientedCmp.lt_of_gt (by simpa using le))
        exact ⟨List.mem_cons_self, fun x hx => by
          rcases List.mem_cons.mp hx with rfl | hx
          · exact ReflCmp.isLE_rfl
          · exact TransCmp.isLE_trans (ih.2 x hx) rev⟩

variable {tip : UInt64} {cs ds : List BranchCandidate} {p : ConvergencePolicy} {b : BranchCandidate}

theorem select_spec (h : selectCanonicalBranch tip cs p = some b) :
    (isBranchEligible tip b p = true ∧ b ∈ cs) ∧
    ∀ c ∈ cs, isBranchEligible tip c p = true → (compareScores (c.score p) (b.score p)).isLE := by
  have spec := best_spec (eligibleScored tip cs p)
  unfold selectCanonicalBranch at h
  cases hb : bestScored (eligibleScored tip cs p) with
  | none => simp [hb] at h
  | some w =>
    rw [hb] at spec
    obtain ⟨win, sc⟩ := w
    simp only [hb, Option.map_some, Option.some.injEq] at h
    subst win
    change (b, sc) ∈ eligibleScored tip cs p ∧ _ at spec
    have mem := spec.1
    simp [eligibleScored] at mem
    obtain ⟨_, ⟨hc, he⟩, rfl, rfl⟩ := mem
    exact ⟨⟨he,hc⟩, fun c hc he => spec.2 (c, c.score p)
      (List.mem_map.mpr ⟨c, List.mem_filter.mpr ⟨hc,he⟩, rfl⟩)⟩

theorem select_is_eligible (h : selectCanonicalBranch tip cs p = some b) :
    isBranchEligible tip b p = true ∧ b ∈ cs := (select_spec h).1

theorem select_dominates_all_eligible (h : selectCanonicalBranch tip cs p = some b)
    (c : BranchCandidate) (hc : c ∈ cs) (he : isBranchEligible tip c p = true) :
    compareScores (c.score p) (b.score p) ≠ .gt :=
  Ordering.isLE_iff_ne_gt.mp ((select_spec h).2 c hc he)

theorem beyond_rewind_never_selected
    (far : tip.toNat - b.fork_epoch.toNat > p.max_rewind_commits.toNat) :
    selectCanonicalBranch tip cs p ≠ some b := by
  intro h
  exact Nat.not_le_of_lt far (of_decide_eq_true (select_is_eligible h).1)

theorem select_none_iff :
    selectCanonicalBranch tip cs p = none ↔ ∀ c ∈ cs, isBranchEligible tip c p = false := by
  constructor
  · intro hn c hc
    have spec := best_spec (eligibleScored tip cs p)
    simp only [selectCanonicalBranch, Option.map_eq_none_iff] at hn
    rw [hn] at spec
    change eligibleScored tip cs p = [] at spec
    by_cases he : isBranchEligible tip c p
    · have h : (c, c.score p) ∈ eligibleScored tip cs p :=
        List.mem_map.mpr ⟨c, List.mem_filter.mpr ⟨hc,he⟩, rfl⟩
      simp [spec] at h
    · exact Bool.eq_false_iff.mpr he
  · intro h
    cases hs : selectCanonicalBranch tip cs p with
    | none => rfl
    | some b =>
      have hb := select_is_eligible hs
      exact False.elim (by simpa [h b hb.2] using hb.1)

/-- No distinctness premise for the six decision fields, even at saturation. -/
theorem select_key_permutation (perm : cs.Perm ds) (tip : UInt64) (p : ConvergencePolicy) :
    (selectCanonicalBranch tip cs p).map (fun x => (x.score p).key) =
    (selectCanonicalBranch tip ds p).map (fun x => (x.score p).key) := by
  have hn : selectCanonicalBranch tip cs p = none ↔ selectCanonicalBranch tip ds p = none := by
    simp only [select_none_iff, perm.mem_iff]
  cases ha : selectCanonicalBranch tip cs p with
  | none => rw [hn.mp ha]
  | some a =>
    cases hb : selectCanonicalBranch tip ds p with
    | none => simp [ha] at hn; exact False.elim (hn hb)
    | some b =>
      have sa := select_spec ha
      have sb := select_spec hb
      exact congrArg some ((score_cmp_eq _ _).mp (OrientedCmp.isLE_antisymm
        (sb.2 _ (perm.mem_iff.mp sa.1.2) sa.1.1) (sa.2 _ (perm.mem_iff.mpr sb.1.2) sb.1.1)))

theorem select_permutation_invariant (perm : cs.Perm ds) (tip : UInt64) (p : ConvergencePolicy)
    (unique : ∀ a ∈ cs, ∀ b ∈ cs, isBranchEligible tip a p → isBranchEligible tip b p →
      (a.score p).key = (b.score p).key → a = b) :
    selectCanonicalBranch tip cs p = selectCanonicalBranch tip ds p := by
  have k := select_key_permutation perm tip p
  cases ha : selectCanonicalBranch tip cs p <;> cases hb : selectCanonicalBranch tip ds p <;>
    simp [ha, hb] at k ⊢
  exact unique _ (select_is_eligible ha).2 _ (perm.mem_iff.mpr (select_is_eligible hb).2)
    (select_is_eligible ha).1 (select_is_eligible hb).1 k

theorem select_last_on_tie (a : BranchCandidate) (ha : isBranchEligible tip a p)
    (hb : isBranchEligible tip b p) (tie : (a.score p).key = (b.score p).key) :
    selectCanonicalBranch tip [a,b] p = some b := by
  have cmp := (score_cmp_eq _ _).mpr tie
  simp [selectCanonicalBranch, eligibleScored, bestScored, ha, hb, cmp]

theorem best_last_maximum (left right : List Scored) (w : Scored)
    (hl : ∀ a ∈ left, (compareScores a.2 w.2).isLE)
    (hr : ∀ a ∈ right, compareScores a.2 w.2 = .lt) :
    bestScored (left ++ w :: right) = some w := by
  induction left with
  | nil =>
    simp only [List.nil_append, bestScored]
    have spec := best_spec right
    cases h : bestScored right with
    | none => rfl
    | some a =>
      rw [h] at spec
      have gt := OrientedCmp.gt_of_lt (hr a spec.1)
      simp [gt]
  | cons a xs ih =>
    have h := ih (fun x hx => hl x (List.mem_cons_of_mem _ hx))
    simp [bestScored, h, hl a List.mem_cons_self]

/-- Characterize the rightmost maximum at any position in an arbitrary input. -/
theorem select_last_maximum (left right : List BranchCandidate)
    (hb : isBranchEligible tip b p)
    (hl : ∀ a ∈ left, isBranchEligible tip a p → (compareScores (a.score p) (b.score p)).isLE)
    (hr : ∀ a ∈ right, isBranchEligible tip a p → compareScores (a.score p) (b.score p) = .lt) :
    selectCanonicalBranch tip (left ++ b :: right) p = some b := by
  have l : ∀ a ∈ eligibleScored tip left p, (compareScores a.2 (b.score p)).isLE := by
    intro a ha
    obtain ⟨x, h, rfl⟩ := List.mem_map.mp ha
    exact hl x (List.mem_filter.mp h).1 (List.mem_filter.mp h).2
  have r : ∀ a ∈ eligibleScored tip right p, compareScores a.2 (b.score p) = .lt := by
    intro a ha
    obtain ⟨x, h, rfl⟩ := List.mem_map.mp ha
    exact hr x (List.mem_filter.mp h).1 (List.mem_filter.mp h).2
  have H := best_last_maximum _ _ (b, b.score p) l r
  unfold selectCanonicalBranch
  simp only [eligibleScored, List.filter_append, List.filter_cons, hb, if_true, List.map_append,
    List.map_cons] at H ⊢
  rw [H]
  rfl

theorem witness_boost_policy_cap (b : BranchCandidate) (p : ConvergencePolicy) :
    (b.score p).effective_commit_depth ≤ (b.score p).valid_commit_depth +
      p.max_witness_override_depth.toNat := by
  apply Nat.le_trans (Nat.min_le_right _ _)
  apply Nat.add_le_add_left
  unfold witnessDepthBoost
  split <;> simp

theorem zero_quorum_disabled (groups : EpochCounts) (p : ConvergencePolicy)
    (hz : p.witness_quorum_senders_per_epoch = 0 ∨ p.witness_quorum_epochs = 0) :
    witnessQuorumMet groups p = false := by
  rcases hz with h | h <;> simp [witnessQuorumMet, h]

theorem witnesses_singleton (w : AppWitness) :
    witnessesByEpoch [w] = [(w.epoch, 1)] := by
  simp [witnessesByEpoch, ExtTreeSet.ofList_singleton, witnessKey]
  rfl

def tally (f : UInt64 → Bool) (gs : EpochCounts) : Nat :=
  (gs.map fun (e,n) => if f e then n else 0).sum

theorem tally_add_key (f : UInt64 → Bool) (gs : EpochCounts) (k : UInt64 × Bytes) :
    tally f (addKey gs k) = tally f gs + (if f k.1 then 1 else 0) := by
  cases gs with
  | nil => simp [tally, addKey]
  | cons g rest =>
    rcases g with ⟨e,n⟩
    by_cases h : k.1 = e
    · cases he : f e <;> simp [addKey, tally, h, he] <;> omega
    · simp [addKey, tally, h, Nat.add_comm]

theorem tally_fold (f : UInt64 → Bool) (ks : List (UInt64 × Bytes)) (gs : EpochCounts) :
    tally f (ks.foldl addKey gs) = tally f gs + ks.countP (fun k => f k.1) := by
  induction ks generalizing gs with
  | nil => simp
  | cons k ks ih =>
    rw [List.foldl_cons, ih, tally_add_key]
    cases h : f k.1 <;> simp [h] <;> omega

/-- Instantiating f with equality to an epoch counts its distinct senders. -/
theorem witness_counts (ws : List AppWitness) (f : UInt64 → Bool) :
    tally f (witnessesByEpoch ws) =
      (ExtTreeSet.ofList (ws.map witnessKey) compare).toList.countP (fun k => f k.1) := by
  unfold witnessesByEpoch
  rw [tally_fold]
  simp [tally]

theorem capped_sum_le (gs : EpochCounts) (limit start : Nat) :
    gs.foldl (fun x g => x + min g.2 limit) start ≤ start + tally (fun _ => true) gs := by
  induction gs generalizing start with
  | nil => simp [tally]
  | cons g gs ih =>
    rw [List.foldl_cons]
    apply Nat.le_trans (ih _)
    simp [tally]
    omega

theorem app_score_le_input (ws : List AppWitness) (p : ConvergencePolicy) :
    appWitnessScore (witnessesByEpoch ws) p ≤ ws.length := by
  apply Nat.le_trans (capped_sum_le _ _ _)
  rw [witness_counts]
  simp only [Nat.zero_add, List.countP_true, ExtTreeSet.length_toList]
  exact Nat.le_trans ExtTreeSet.size_ofList_le (by simp)

theorem score_fields_fit (b : BranchCandidate) (p : ConvergencePolicy)
    (bound : b.app_witnesses.length < 2^64) :
    let s := b.score p
    (UInt64.ofNat s.valid_commit_depth).toNat = s.valid_commit_depth ∧
    (UInt64.ofNat s.effective_commit_depth).toNat = s.effective_commit_depth ∧
    (UInt64.ofNat s.app_witness_score).toNat = s.app_witness_score := by
  have fit (n : Nat) (h : n < 2^64) : (UInt64.ofNat n).toNat = n :=
    Nat.mod_eq_of_lt h
  refine ⟨fit _ ?_, fit _ ?_, fit _ ?_⟩
  · exact Nat.lt_of_le_of_lt (Nat.sub_le _ _) b.tip_epoch.toNat_lt
  · exact Nat.lt_of_le_of_lt (Nat.min_le_left _ _) (by decide)
  · exact Nat.lt_of_le_of_lt (app_score_le_input _ _) bound

-- Tally alone would permit a split group. Strictly descending group keys
-- rule this out. The accumulator contains the already visited epochs.
theorem grouped_fold (ks : List (UInt64 × Bytes)) (gs : EpochCounts)
    (sorted : ks.Pairwise (fun a b => (compare a.1 b.1).isLE))
    (desc : gs.Pairwise (fun a b => compare b.1 a.1 = .lt))
    (bound : ∀ g ∈ gs, ∀ k ∈ ks, (compare g.1 k.1).isLE) :
    (ks.foldl addKey gs).Pairwise (fun a b => compare b.1 a.1 = .lt) := by
  induction ks generalizing gs with
  | nil => exact desc
  | cons k ks ih =>
    obtain ⟨le,tail⟩ := List.pairwise_cons.mp sorted
    rw [List.foldl_cons]
    apply ih _ tail
    · cases gs with
      | nil => simp [addKey]
      | cons g rest =>
        have h := bound g (by simp) k (by simp)
        by_cases he : k.1 = g.1
        · simp only [addKey, he, beq_self_eq_true, if_true]
          exact List.pairwise_cons.mpr (List.pairwise_cons.mp desc)
        · have lt := (Ordering.isLE_iff_eq_lt_or_eq_eq.mp h).resolve_right
            (fun heq => he (LawfulEqOrd.compare_eq_iff_eq.mp heq).symm)
          simp only [addKey, beq_eq_false_iff_ne.mpr he, Bool.false_eq_true, if_false]
          refine List.pairwise_cons.mpr ⟨?_,desc⟩
          intro b hb
          rcases List.mem_cons.mp hb with rfl | hb
          · exact lt
          · exact TransCmp.lt_trans ((List.pairwise_cons.mp desc).1 b hb) lt
    · intro g hg x hx
      have mem : g.1 = k.1 ∨ g ∈ gs := by
        cases gs with
        | nil => simp [addKey] at hg; simp [hg]
        | cons a rest =>
          by_cases he : k.1 = a.1
          · simp [addKey, he] at hg
            rcases hg with rfl | hg
            · exact Or.inl he.symm
            · exact Or.inr (by simp [hg])
          · simp [addKey, he] at hg
            rcases hg with rfl | hg
            · exact Or.inl rfl
            · exact Or.inr (List.mem_cons.mpr hg)
      rcases mem with h | h
      · rw [h]; exact le x hx
      · exact bound g h x (List.mem_cons_of_mem k hx)

theorem one_group_per_epoch (ws : List AppWitness) :
    ((witnessesByEpoch ws).map Prod.fst).Nodup := by
  let keys := ExtTreeSet.ofList (ws.map witnessKey) compare
  have sorted : keys.toList.Pairwise (fun a b => (compare a.1 b.1).isLE) := by
    refine ExtTreeSet.ordered_toList.imp ?_
    intro a b h
    change (compare a.1 b.1).then (compare a.2 b.2) = .lt at h
    exact Ordering.isLE_iff_eq_lt_or_eq_eq.mpr ((Ordering.then_eq_lt.mp h).imp_right And.left)
  apply List.pairwise_map.mpr
  refine (grouped_fold _ [] sorted (by simp) (by simp)).imp ?_
  intro a b h he
  change a.1 = b.1 at he
  simp [he] at h

end Marmot
