/-!
Minimal Lean 4 kernel module for symbolic asymptotic time and space complexity contracts.
Uses only Lean 4 `Init` (zero Mathlib, zero `sorry`, zero `axiom`).
-/

namespace Weierstrass.Asymptotic

/-- Symbolic asymptotic growth expressions allowed in complexity baselines. -/
inductive ComplexityExpr where
  | const
  | log
  | linear
  | nlogn
  | poly (k : Nat)
  | exp
  | fact
  | add (a b : ComplexityExpr)
  | mul (a b : ComplexityExpr)
  | max (a b : ComplexityExpr)
  deriving Repr, DecidableEq

/-- Readable asymptotic shorthands used in generated verification manifests. -/
abbrev O1 : ComplexityExpr := ComplexityExpr.const
abbrev OlogN : ComplexityExpr := ComplexityExpr.log
abbrev ON : ComplexityExpr := ComplexityExpr.linear
abbrev ONLogN : ComplexityExpr := ComplexityExpr.nlogn
abbrev ON2 : ComplexityExpr := ComplexityExpr.poly 2
abbrev ON3 : ComplexityExpr := ComplexityExpr.poly 3
abbrev OExp : ComplexityExpr := ComplexityExpr.exp
abbrev OFact : ComplexityExpr := ComplexityExpr.fact
abbrev OAdd : ComplexityExpr -> ComplexityExpr -> ComplexityExpr := ComplexityExpr.add
abbrev OMul : ComplexityExpr -> ComplexityExpr -> ComplexityExpr := ComplexityExpr.mul
abbrev OMax : ComplexityExpr -> ComplexityExpr -> ComplexityExpr := ComplexityExpr.max

/-- Canonical lexicographic growth rank: `(class, polynomial degree, log degree)`. -/
structure GrowthOrder where
  cls : Nat
  polyDeg : Nat
  logDeg : Nat
  deriving Repr, DecidableEq

namespace GrowthOrder

/-- Decidable lexicographic dominance relation over growth orders. -/
def le (a b : GrowthOrder) : Bool :=
  Nat.blt a.cls b.cls ||
    (Nat.beq a.cls b.cls &&
      (Nat.blt a.polyDeg b.polyDeg ||
        (Nat.beq a.polyDeg b.polyDeg && Nat.ble a.logDeg b.logDeg)))

/-- Lexicographic maximum of two growth orders. -/
def max (a b : GrowthOrder) : GrowthOrder :=
  if le a b then b else a

theorem le_refl (a : GrowthOrder) : le a a = true := by
  simp [le, Nat.blt_eq, Nat.beq_eq, Nat.ble_eq]

theorem le_trans (a b c : GrowthOrder) (hab : le a b = true) (hbc : le b c = true) :
    le a c = true := by
  simp only [le, Bool.or_eq_true, Bool.and_eq_true, Nat.blt_eq, Nat.beq_eq, Nat.ble_eq] at hab hbc ⊢
  omega

theorem max_comm (a b : GrowthOrder) : max a b = max b a := by
  cases a with
  | mk ac ap al =>
    cases b with
    | mk bc bp bl =>
      unfold max
      by_cases h1 : le ⟨ac, ap, al⟩ ⟨bc, bp, bl⟩ = true
      · by_cases h2 : le ⟨bc, bp, bl⟩ ⟨ac, ap, al⟩ = true
        · simp only [h1, h2, ite_true]
          simp only [le, Bool.or_eq_true, Bool.and_eq_true, Nat.blt_eq, Nat.beq_eq, Nat.ble_eq] at h1 h2
          have hac : ac = bc := by omega
          have hap : ap = bp := by omega
          have hal : al = bl := by omega
          simp [hac, hap, hal]
        · simp [h1, h2]
      · by_cases h2 : le ⟨bc, bp, bl⟩ ⟨ac, ap, al⟩ = true
        · simp [h1, h2]
        · simp only [le, Bool.or_eq_true, Bool.and_eq_true, Nat.blt_eq, Nat.beq_eq, Nat.ble_eq] at h1 h2
          omega

end GrowthOrder

/-- Normalize any symbolic complexity expression to its dominant growth order. -/
def rank : ComplexityExpr -> GrowthOrder
  | ComplexityExpr.const => ⟨0, 0, 0⟩
  | ComplexityExpr.log => ⟨0, 0, 1⟩
  | ComplexityExpr.linear => ⟨0, 1, 0⟩
  | ComplexityExpr.nlogn => ⟨0, 1, 1⟩
  | ComplexityExpr.poly k => ⟨0, k, 0⟩
  | ComplexityExpr.exp => ⟨1, 1, 0⟩
  | ComplexityExpr.fact => ⟨2, 1, 0⟩
  | ComplexityExpr.add a b => GrowthOrder.max (rank a) (rank b)
  | ComplexityExpr.max a b => GrowthOrder.max (rank a) (rank b)
  | ComplexityExpr.mul a b =>
      let ra := rank a
      let rb := rank b
      if ra.cls == 0 && rb.cls == 0 then
        ⟨0, ra.polyDeg + rb.polyDeg, ra.logDeg + rb.logDeg⟩
      else
        GrowthOrder.max ra rb

/-- Decidable asymptotic preorder: `le a b = true` means `a` is bounded by `b`. -/
def le (a b : ComplexityExpr) : Bool :=
  GrowthOrder.le (rank a) (rank b)

theorem le_refl (e : ComplexityExpr) : le e e = true :=
  GrowthOrder.le_refl (rank e)

theorem le_trans (a b c : ComplexityExpr) (hab : le a b = true) (hbc : le b c = true) :
    le a c = true :=
  GrowthOrder.le_trans (rank a) (rank b) (rank c) hab hbc

theorem add_comm_rank (a b : ComplexityExpr) :
    rank (ComplexityExpr.add a b) = rank (ComplexityExpr.add b a) :=
  GrowthOrder.max_comm (rank a) (rank b)

theorem mul_linear_log_eq_nlogn :
    rank (ComplexityExpr.mul ComplexityExpr.linear ComplexityExpr.log) = rank ComplexityExpr.nlogn :=
  rfl

theorem hierarchy_chain :
    le O1 OlogN = true ∧
    le OlogN ON = true ∧
    le ON ONLogN = true ∧
    le ONLogN ON2 = true ∧
    le ON2 OExp = true ∧
    le OExp OFact = true :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Symbolic time and space contract for a single tracked code segment. -/
structure SegmentContract where
  methodId : String
  time : ComplexityExpr
  space : ComplexityExpr
  timeThreshold : ComplexityExpr
  spaceThreshold : ComplexityExpr
  timeOk : le time timeThreshold = true
  spaceOk : le space spaceThreshold = true

/-- Non-regression proof step comparing a candidate segment against PR-base bounds. -/
structure RatchetStep where
  methodId : String
  baseTime : ComplexityExpr
  candTime : ComplexityExpr
  baseSpace : ComplexityExpr
  candSpace : ComplexityExpr
  timeNoRegress : le candTime baseTime = true
  spaceNoRegress : le candSpace baseSpace = true

/-- Batch-check `(time, space, timeThreshold, spaceThreshold)` contracts in the kernel. -/
def allSegmentsOk : List (ComplexityExpr × ComplexityExpr × ComplexityExpr × ComplexityExpr) -> Bool
  | [] => true
  | (t, s, tt, st) :: rest => le t tt && le s st && allSegmentsOk rest

/-- Batch-check `(baseTime, candTime, baseSpace, candSpace)` ratchet steps in the kernel. -/
def allRatchetsOk : List (ComplexityExpr × ComplexityExpr × ComplexityExpr × ComplexityExpr) -> Bool
  | [] => true
  | (bt, ct, bs, cs) :: rest => le ct bt && le cs bs && allRatchetsOk rest

/-- Batch-check `(candidateThreshold, ceilingThreshold)` non-weakening pairs in the kernel. -/
def allThresholdsOk : List (ComplexityExpr × ComplexityExpr) -> Bool
  | [] => true
  | (ct, bt) :: rest => le ct bt && allThresholdsOk rest

end Weierstrass.Asymptotic
