import MarmotCore.Wire

namespace Next
open Marmot

structure Input where
  buf : ByteArray
  pos : Nat

def Input.rest (s : Input) : Bytes := s.buf.data.toList.drop s.pos
@[inline] def Input.peek (s : Input) := s.buf[s.pos]?
@[inline] def Input.next (s : Input) : Input := ⟨s.buf,s.pos+1⟩

theorem peek_cons (s : Input) (b : UInt8) (bs : Bytes) (h : s.rest = b :: bs) :
    s.peek = some b ∧ s.next.rest = bs := by
  have p := congrArg List.head? h
  have q := congrArg List.tail h
  simp only [Input.rest, List.head?_drop, Array.getElem?_toList, List.head?_cons] at p
  simp only [Input.rest,List.tail_drop,List.tail_cons] at q
  exact ⟨p,q⟩

structure Cursor {α : Type} (c : Codec α) where
  write : ByteArray → α → ByteArray
  read : Nat → Input → Option (α × Input)
  writes : ∀ a x, (write a x).data.toList = a.data.toList ++ c.put x
  reads : ∀ n s x tail, (c.put x).length ≤ n → s.rest = c.put x ++ tail →
    ∃ t, read n s = some (x,t) ∧ t.rest = tail

namespace Cursor
variable {α β : Type} {c : Codec α} {d : Codec β}

def encode (k : Cursor c) (x : α) := k.write ByteArray.empty x

def decode (k : Cursor c) (b : ByteArray) : Except Unit α :=
  match k.read b.size ⟨b,0⟩ with
  | none => .error ()
  | some (x,t) => if t.buf.size ≤ t.pos then .ok x else .error ()

theorem encode_eq (k : Cursor c) (x : α) : k.encode x = c.encode x := by
  apply ByteArray.ext
  apply Array.toList_inj.mp
  simp [encode,k.writes,Codec.encode]

theorem decode_eq (k : Cursor c) (x : α) : k.decode (c.encode x) = .ok x := by
  have h : (c.encode x).data.toList = c.put x := by simp [Codec.encode]
  have hl := congrArg List.length h
  simp only [Array.length_toList,ByteArray.size_data] at hl
  obtain ⟨t,ht,he⟩ := k.reads (c.encode x).size ⟨c.encode x,0⟩ x [] (by omega)
    (by simp [Input.rest,h])
  simp only [Input.rest,List.drop_eq_nil_iff,Array.length_toList,ByteArray.size_data] at he
  simp [decode, ht, he]

def byte : Cursor Codec.byte where
  write := ByteArray.push
  read _ s := s.peek.map (·,s.next)
  writes _ _ := by simp [Codec.byte]
  reads _ s b tail _ h := by
    obtain ⟨hp,hr⟩ := peek_cons s b tail h
    exact ⟨s.next,by simp [hp],hr⟩

def bool : Cursor Codec.bool where
  write a b := a.push (if b then 1 else 0)
  read _ s := match s.peek with
    | some 0 => some (false,s.next)
    | some 1 => some (true,s.next)
    | _ => none
  writes _ _ := by simp [Codec.bool]
  reads _ s b tail _ h := by
    obtain ⟨hp,hr⟩ := peek_cons s (if b then 1 else 0) tail h
    exact ⟨s.next,by cases b <;> simp [hp],hr⟩

@[inline] def iso (k : Cursor c) {pack : β → α} {unpack : α → β}
    {inv : ∀ x, unpack (pack x) = x} : Cursor (c.iso pack unpack inv) where
  write a x := k.write a (pack x)
  read n s := (k.read n s).map fun (v,t) => (unpack v,t)
  writes a x := k.writes a (pack x)
  reads n s x tail hl h := by
    obtain ⟨t,e,ht⟩ := k.reads n s (pack x) tail hl h
    exact ⟨t,by simp [e,inv],ht⟩

@[inline] def pair (k : Cursor c) (l : Cursor d) : Cursor (c.pair d) where
  write a x := l.write (k.write a x.1) x.2
  read n s := do
    let (a,t) ← k.read n s
    let (b,u) ← l.read n t
    return ((a,b),u)
  writes a x := by simp [Codec.pair,l.writes,k.writes,List.append_assoc]
  reads n s x tail hl h := by
    rcases x with ⟨a,b⟩
    simp only [Codec.pair,List.length_append,List.append_assoc] at hl h
    obtain ⟨t,e,ht⟩ := k.reads n s a (d.put b ++ tail) (by omega) h
    obtain ⟨u,f,hu⟩ := l.reads n t b tail (by omega) ht
    exact ⟨u,by simp [e,f],hu⟩

@[inline] def optional (k : Cursor c) : Cursor c.optional where
  write a
    | none => a.push 0
    | some x => k.write (a.push 1) x
  read n s := match s.peek with
    | some 0 => some (none,s.next)
    | some 1 => (k.read n s.next).map fun (x,t) => (some x,t)
    | _ => none
  writes a x := by cases x <;> simp [Codec.optional,k.writes]
  reads n s x tail hl h := by
    cases x with
    | none =>
      obtain ⟨e,et⟩ := peek_cons s 0 tail h
      exact ⟨s.next,by simp [e],et⟩
    | some x =>
      obtain ⟨e,et⟩ := peek_cons s 1 (c.put x ++ tail) h
      simp only [Codec.optional,List.length_cons] at hl
      obtain ⟨t,f,ht⟩ := k.reads n s.next x tail (by omega) et
      exact ⟨t,by simp [e,f],ht⟩

def putList (k : Cursor c) : ByteArray → List α → ByteArray
  | a, [] => a.push 0
  | a, x :: xs => putList k (k.write (a.push 1) x) xs

def readList (k : Cursor c) : Nat → Input → List α → Option (List α × Input)
  | 0, _, _ => none
  | n+1, s, acc => match s.peek with
    | some 0 => some (acc.reverse,s.next)
    | some 1 => match k.read n s.next with
      | none => none
      | some (x,t) => readList k n t (x::acc)
    | _ => none

theorem write_list (k : Cursor c) (a : ByteArray) (xs : List α) :
    (putList k a xs).data.toList = a.data.toList ++ Codec.writeMany c xs := by
  induction xs generalizing a with
  | nil => simp [putList,Codec.writeMany]
  | cons x xs ih => simp [putList,ih,k.writes,Codec.write_many_cons]

theorem read_list (k : Cursor c) (n : Nat) (s : Input) (xs acc : List α) (tail : Bytes)
    (hl : (Codec.writeMany c xs).length ≤ n)
    (h : s.rest = Codec.writeMany c xs ++ tail) :
    ∃ t, readList k n s acc = some (acc.reverse ++ xs,t) ∧ t.rest = tail := by
  induction xs generalizing n s acc with
  | nil =>
    obtain ⟨e,et⟩ := peek_cons s 0 tail h
    cases n with
    | zero => simp [Codec.writeMany] at hl
    | succ n => exact ⟨s.next,by simp [readList,e],et⟩
  | cons x xs ih =>
    simp only [Codec.write_many_cons,List.length_cons,List.length_append,
      List.cons_append,List.append_assoc] at hl h
    cases n with
    | zero => omega
    | succ n =>
      obtain ⟨e,et⟩ := peek_cons s 1 _ h
      obtain ⟨t,f,ft⟩ := k.reads n s.next x _ (by omega) et
      obtain ⟨u,g,gu⟩ := ih n t (x::acc) (by omega) ft
      exact ⟨u,by simp [readList,e,f,g],gu⟩

def many (k : Cursor c) : Cursor c.many where
  write := putList k
  read n s := readList k n s []
  writes := write_list k
  reads n s xs tail hl h := by simpa using read_list k n s xs [] tail hl h

def raw (a : ByteArray) (xs : Bytes) := xs.foldl ByteArray.push a

theorem raw_write (a : ByteArray) (xs : Bytes) :
    (raw a xs).data.toList = a.data.toList ++ xs := by
  unfold raw
  induction xs generalizing a with
  | nil => simp
  | cons x xs ih => simp [ih]

def getWord : Nat → Input → Option (Nat × Input)
  | 0, s => some (0,s)
  | n+1, s => do
    let x ← s.peek
    let (v,t) ← getWord n s.next
    return (x.toNat + 256*v,t)

theorem read_word (n v : Nat) (s : Input) (tail : Bytes)
    (hv : v < 256^n) (h : s.rest = Codec.putLE n v ++ tail) :
    ∃ t, getWord n s = some (v,t) ∧ t.rest = tail := by
  induction n generalizing v s with
  | zero =>
    have : v = 0 := by simpa using hv
    subst v
    exact ⟨s,rfl,h⟩
  | succ n ih =>
    have bound : v/256 < 256^n :=
      (Nat.div_lt_iff_lt_mul (by decide : 0 < 256)).mpr (by simpa [Nat.pow_succ] using hv)
    obtain ⟨p,hp⟩ := peek_cons s (UInt8.ofNat v) (Codec.putLE n (v/256) ++ tail) h
    obtain ⟨t,e,et⟩ := ih (v/256) s.next bound hp
    have low : (UInt8.ofNat v).toNat = v % 256 := rfl
    exact ⟨t,by simp [getWord,p,e,low,Nat.mod_add_div],et⟩

def u64 : Cursor Codec.u64 where
  write a v := raw a (Codec.putLE 8 v.toNat)
  read _ s := (getWord 8 s).map fun (v,t) => (UInt64.ofNat v,t)
  writes a v := raw_write a _
  reads _ s v tail _ h := by
    obtain ⟨t,e,et⟩ := read_word 8 v.toNat s tail v.toNat_lt h
    exact ⟨t,by simp [e],et⟩

def digest : Cursor Codec.digest where
  write a x := raw a x.val
  read _ s :=
    let xs := (s.buf.extract s.pos (s.pos+32)).data.toList
    if h : xs.length = 32 then some (⟨xs,h⟩,⟨s.buf,s.pos+32⟩) else none
  writes a x := raw_write a _
  reads _ s x tail _ h := by
    change s.rest = x.val ++ tail at h
    have he : (s.buf.extract s.pos (s.pos+32)).data.toList = x.val := by
      rw [ByteArray.data_extract,Array.toList_extract,List.extract_eq_take_drop,Nat.add_sub_cancel_left]
      change (s.rest.take 32) = x.val
      rw [h]
      simpa only [x.property] using (List.take_left (l₁ := x.val) (l₂ := tail))
    refine ⟨⟨s.buf,s.pos+32⟩,by simp only [he,x.property, ↓reduceDIte],?_⟩
    change s.buf.data.toList.drop (s.pos+32) = tail
    rw [← List.drop_drop]
    change s.rest.drop 32 = tail
    rw [h]
    simpa only [x.property] using (List.drop_left (l₁ := x.val) (l₂ := tail))

def bytes : Cursor Wire.bytes := many byte
def priority : Cursor Wire.priority := bool.iso
def policy : Cursor Wire.policy := (u64.pair (u64.pair (u64.pair u64))).iso
def witness : Cursor Wire.witness := (u64.pair bytes).iso
def branch : Cursor Wire.branch :=
  (bytes.pair (u64.pair (u64.pair (priority.pair (bytes.pair (digest.pair (many witness))))))).iso
def request : Cursor Wire.request := (u64.pair (policy.pair (many branch))).iso
def row : Cursor Wire.row :=
  bytes.pair (bool.pair (u64.pair (u64.pair (bool.pair u64))))
def response : Cursor Wire.response :=
  (bool.pair (bytes.optional.pair (bytes.optional.pair (byte.pair (row.many.pair byte))))).iso

end Cursor
end Next
