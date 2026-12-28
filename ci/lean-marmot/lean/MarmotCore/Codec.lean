import MarmotCore.Convergence

namespace Marmot
/-- The suffix law is stronger than an isolated round trip. The parser is
    compositional. Its fuel is a bound on list lengths, taken once per frame. -/
structure Codec (α : Type) where
  put : α → Bytes
  get : Nat → Bytes → Option (α × Bytes)
  law : ∀ a tail n, (put a).length ≤ n → get n (put a ++ tail) = some (a,tail)

namespace Codec
variable {α β : Type}

def encode (c : Codec α) (a : α) : ByteArray := (c.put a).toByteArray

def decode (c : Codec α) (data : ByteArray) : Except Unit α :=
  let bytes := data.data.toList
  match c.get bytes.length bytes with
  | some (a, []) => .ok a
  | _ => .error ()

theorem roundtrip (c : Codec α) (a : α) : c.decode (c.encode a) = .ok a := by
  have h := c.law a [] (c.put a).length (Nat.le_refl _)
  simp only [List.append_nil] at h
  simp [decode, encode, h]

def byte : Codec UInt8 where
  put b := [b]
  get _ bs := match bs with
    | b :: rest => some (b,rest)
    | [] => none
  law _ _ _ _ := rfl

def bool : Codec Bool where
  put b := [if b then 1 else 0]
  get _ bs := match bs with
    | 0 :: rest => some (false,rest)
    | 1 :: rest => some (true,rest)
    | _ => none
  law b _ _ _ := by cases b <;> rfl

def iso (c : Codec α) (pack : β → α) (unpack : α → β)
    (inv : ∀ b, unpack (pack b) = b) : Codec β where
  put b := c.put (pack b)
  get n bs := (c.get n bs).map (fun (a,rest) => (unpack a,rest))
  law b tail n h := by simp [c.law (pack b) tail n h, inv]

def pair (c : Codec α) (d : Codec β) : Codec (α × β) where
  put x := c.put x.1 ++ d.put x.2
  get n bs := do
    let (a,t) ← c.get n bs
    let (b,u) ← d.get n t
    return ((a,b),u)
  law x tail n h := by
    rcases x with ⟨a,b⟩
    simp only [List.length_append] at h
    have hc : (c.put a).length ≤ n := by omega
    have hd : (d.put b).length ≤ n := by omega
    simp [List.append_assoc, c.law a _ n hc, d.law b tail n hd]

def optional (c : Codec α) : Codec (Option α) where
  put x := match x with
    | none => [0]
    | some a => 1 :: c.put a
  get n bs := match bs with
    | 0 :: t => some (none,t)
    | 1 :: t => (c.get n t).map fun (a,rest) => (some a,rest)
    | _ => none
  law x tail n h := by
    cases x with
    | none => rfl
    | some a =>
      simp only [List.length_cons] at h
      have ha : (c.put a).length ≤ n := by omega
      simp [c.law a tail n ha]

-- flatMap uses Lean's tail-recursive implementation. Direct recursion on
-- every encoded byte can exhaust a small caller stack for a valid large ID.
def writeMany (c : Codec α) (xs : List α) : Bytes :=
  xs.flatMap (fun x => 1 :: c.put x) ++ [0]

theorem write_many_cons (c : Codec α) (x : α) (xs : List α) :
    writeMany c (x :: xs) = 1 :: (c.put x ++ writeMany c xs) := by
  simp [writeMany, List.append_assoc]

def readMany (c : Codec α) : Nat → List α → Bytes → Option (List α × Bytes)
  | 0, _, _ => none
  | n+1, acc, bs => match bs with
    | 0 :: t => some (acc.reverse, t)
    | 1 :: t => match c.get n t with
      | none => none
      | some (x, rest) => readMany c n (x :: acc) rest
    | _ => none

theorem read_many_law (c : Codec α) (xs acc : List α) (tail : Bytes) (n : Nat)
    (h : (writeMany c xs).length ≤ n) :
    readMany c n acc (writeMany c xs ++ tail) = some (acc.reverse ++ xs,tail) := by
  induction xs generalizing n acc with
  | nil => cases n <;> simp_all [readMany, writeMany]
  | cons x xs ih =>
    simp only [write_many_cons, List.length_cons, List.length_append] at h
    cases n with
    | zero => omega
    | succ n =>
      have hx : (c.put x).length ≤ n := by omega
      have ht : (writeMany c xs).length ≤ n := by omega
      simp [write_many_cons, readMany, List.append_assoc, c.law x _ n hx, ih (x :: acc) n ht]

def many (c : Codec α) : Codec (List α) where
  put := writeMany c
  get n := readMany c n []
  law xs tail n h := by simpa using read_many_law c xs [] tail n h

def putLE : Nat → Nat → Bytes
  | 0, _ => []
  | k+1, v => UInt8.ofNat v :: putLE k (v/256)

def getLE : Nat → Bytes → Option (Nat × Bytes)
  | 0, t => some (0,t)
  | _+1, [] => none
  | k+1, b :: t => (getLE k t).map fun (r,u) => (b.toNat + 256*r, u)

theorem little_endian (k v : Nat) (tail : Bytes) (bound : v < 256^k) :
    getLE k (putLE k v ++ tail) = some (v,tail) := by
  induction k generalizing v with
  | zero =>
    have hv : v = 0 := by simpa using bound
    simp [hv, putLE, getLE]
  | succ k ih =>
    have h : v/256 < 256^k := by
      exact (Nat.div_lt_iff_lt_mul (by decide : 0 < 256)).mpr (by simpa [Nat.pow_succ] using bound)
    have hbyte : (UInt8.ofNat v).toNat = v % 256 := rfl
    simp only [putLE, List.cons_append, getLE, ih _ h, Option.map_some, hbyte, Nat.mod_add_div]

def u64 : Codec UInt64 where
  put v := putLE 8 v.toNat
  get _ bs := (getLE 8 bs).map fun (v,t) => (UInt64.ofNat v,t)
  law v tail _ _ := by
    have h : v.toNat < 256^8 := v.toNat_lt
    simp [little_endian 8 _ tail h]

def digest : Codec Digest where
  put x := x.val
  get _ bs :=
    if h : (bs.take 32).length = 32 then some (⟨bs.take 32,h⟩, bs.drop 32)
    else none
  law x tail _ _ := by
    have ht : (x.val ++ tail).take 32 = x.val := by simpa only [x.property] using (List.take_left (l₁ := x.val) (l₂ := tail))
    have hd : (x.val ++ tail).drop 32 = tail := by simpa only [x.property] using (List.drop_left (l₁ := x.val) (l₂ := tail))
    simp [ht, hd, x.property]

end Codec
end Marmot
