import Next.Fast

namespace Next.Direct
open Marmot

-- Bounds checked once at entry. getD keeps this implementation total even when
-- called on a shorter buffer. No lists, dictionaries or Option pairs per limb.
def number (a : ByteArray) (i : Nat) : Nat → Nat
  | 0 => 0
  | n+1 => (a[i]?.getD 0).toNat + 256 * number a (i+1) n

def output (a : ByteArray) (v : Nat) : Nat → ByteArray
  | 0 => a
  | n+1 => output (a.push (UInt8.ofNat v)) (v/256) n

theorem number_law (n v : Nat) (s : Input) (tail : Bytes)
    (hv : v < 256^n) (h : s.rest = Codec.putLE n v ++ tail) :
    number s.buf s.pos n = v ∧ (⟨s.buf,s.pos+n⟩ : Input).rest = tail ∧
    s.pos+n ≤ s.buf.size ∨ n = 0 ∧ v = 0 ∧ s.rest = tail := by
  induction n generalizing s v with
  | zero =>
    have : v = 0 := by simpa using hv
    exact .inr ⟨rfl,this,h⟩
  | succ n ih =>
    have bound : v/256 < 256^n :=
      (Nat.div_lt_iff_lt_mul (by decide : 0 < 256)).mpr (by simpa [Nat.pow_succ] using hv)
    obtain ⟨p,hp⟩ := peek_cons s (UInt8.ofNat v) (Codec.putLE n (v/256) ++ tail) h
    have low : (UInt8.ofNat v).toNat = v % 256 := rfl
    have t : number s.buf (s.pos+1) n = v/256 ∧
        (⟨s.buf,s.pos+1+n⟩ : Input).rest = tail ∧ s.pos+1+n ≤ s.buf.size := by
      rcases ih (v/256) s.next bound hp with g|⟨rfl,e,r⟩
      · exact g
      · have hb : s.pos < s.buf.size := by
          apply Classical.byContradiction
          intro hb
          simp [Input.peek,hb] at p
        exact ⟨e.symm,r,by omega⟩
    unfold Input.peek at p
    left
    rw [show s.pos+n.succ = s.pos+1+n by omega]
    exact ⟨by simp [number,p,t.1,low,Nat.mod_add_div],t.2⟩

theorem output_law (a : ByteArray) (v n : Nat) :
    (output a v n).data.toList = a.data.toList ++ Codec.putLE n v := by
  induction n generalizing a v with
  | zero => simp [output,Codec.putLE]
  | succ n ih => simp [output,ih,Codec.putLE]

@[inline] def word : Cursor Codec.u64 where
  write a v := output a v.toNat 8
  read _ s := if s.pos+8 ≤ s.buf.size then
      some (UInt64.ofNat (number s.buf s.pos 8),⟨s.buf,s.pos+8⟩)
    else none
  writes a v := output_law a _ 8
  reads _ s v tail _ h := by
    rcases number_law 8 v.toNat s tail v.toNat_lt h with ⟨a,b,c⟩|⟨e,_⟩
    · exact ⟨_,by simp [c,a],b⟩
    · contradiction

def getBytes (a : ByteArray) (i : Nat) (acc : Bytes) : Nat → Option (Bytes × Input)
  | 0 => none
  | n+1 => match a[i]? with
    | some 0 => some (acc.reverse,⟨a,i+1⟩)
    | some 1 => match a[i+1]? with
      | some b => getBytes a (i+2) (b::acc) n
      | none => none
    | _ => none

theorem bytes_law (s : Input) (xs acc tail : Bytes) (n : Nat)
    (hl : (Codec.writeMany Codec.byte xs).length ≤ n)
    (h : s.rest = Codec.writeMany Codec.byte xs ++ tail) :
    ∃ t, getBytes s.buf s.pos acc n = some (acc.reverse ++ xs,t) ∧ t.rest = tail := by
  induction xs generalizing s acc n with
  | nil =>
    cases n with
    | zero => simp [Codec.writeMany] at hl
    | succ n =>
      obtain ⟨e,et⟩ := peek_cons s 0 _ h
      unfold Input.peek at e
      exact ⟨s.next,by simp [getBytes,e,Input.next],et⟩
  | cons x xs ih =>
    rw [Codec.write_many_cons] at hl h
    change (1::x::Codec.writeMany Codec.byte xs).length ≤ n at hl
    simp only [List.length_cons] at hl
    cases n with
    | zero => omega
    | succ n =>
      obtain ⟨p,q⟩ := peek_cons s 1 (x::(Codec.writeMany Codec.byte xs ++ tail)) h
      obtain ⟨r,v⟩ := peek_cons s.next x _ q
      obtain ⟨t,e,et⟩ := ih s.next.next (x::acc) n (by omega) v
      simp only [Input.peek,Input.next] at p r e
      exact ⟨t,by simp [getBytes,p,r,e],et⟩

@[inline] def bytes : Cursor Wire.bytes where
  write := Cursor.bytes.write
  read n s := getBytes s.buf s.pos [] n
  writes := Cursor.bytes.writes
  reads n s xs tail hl h := by simpa using bytes_law s xs [] tail n hl h

def policy : Cursor Wire.policy := (word.pair (word.pair (word.pair word))).iso
def witness : Cursor Wire.witness := (word.pair bytes).iso
def branch : Cursor Wire.branch :=
  (bytes.pair (word.pair (word.pair (Cursor.priority.pair
    (bytes.pair (Cursor.digest.pair (Cursor.many witness))))))).iso
def request : Cursor Wire.request := (word.pair (policy.pair (Cursor.many branch))).iso
def row : Cursor Wire.row :=
  bytes.pair (Cursor.bool.pair (word.pair (word.pair (Cursor.bool.pair word))))
def response : Cursor Wire.response :=
  (Cursor.bool.pair (bytes.optional.pair (bytes.optional.pair (Cursor.byte.pair
    (row.many.pair Cursor.byte))))).iso

@[export next_direct_step]
def step (b : ByteArray) : ByteArray :=
  match request.decode b with
  | .error _ => ⟨#[0xee]⟩
  | .ok q => response.encode (evaluateFast q)

theorem direct_roundtrip (q : Request) :
    Wire.response.decode (step (encode q)) = .ok (evaluateFast q) := by
  simp only [step,encode,Cursor.decode_eq,Cursor.encode_eq,Codec.roundtrip]

end Next.Direct
