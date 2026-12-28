import Next.Direct
open Marmot Next

namespace Spec
theorem winner (q : Request) :
    (Wire.response.decode (Direct.step (encode q))).map Response.winner =
      .ok ((selectCanonicalBranch q.current_tip_epoch q.candidates q.policy).map (·.id)) := by
  rw [Direct.direct_roundtrip, ← same_winner]
  rfl

theorem effects (q : Request) :
    (Wire.response.decode (Direct.step (encode q))).map Response.effects =
      .ok (evaluate q).effects := by
  rw [Direct.direct_roundtrip, ← same_effects]
  rfl
end Spec

#print axioms Spec.winner
#print axioms Spec.effects
#print axioms Next.Direct.step
