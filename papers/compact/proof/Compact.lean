import Std

/- Deterministic part of the clean-game argument for Quai Compact.
   All hypotheses are explicit. No model of quantum states, SHA-256 or Rust. -/
namespace Compact

/-- The proposed remaining depths are obtainable from the disclosed suffix. -/
def Within : List Nat → List Nat → Prop
  | [], [] => True
  | x :: xs, y :: ys => x ≤ y ∧ Within xs ys
  | _, _ => False

theorem monotone_sum {xs ys : List Nat} (h : Within xs ys) :
    xs.sum ≤ ys.sum ∧ (xs.sum = ys.sum → xs = ys) := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => simp
    | cons => simp [Within] at h
  | cons x xs ih =>
    cases ys with
    | nil => simp [Within] at h
    | cons y ys =>
      simp only [Within] at h
      obtain ⟨hs, he⟩ := ih h.2
      have hxy := h.1
      simp only [List.sum_cons]
      constructor
      · omega
      · intro hx
        have eq : x = y := by omega
        have tail := he (by omega)
        rw [eq, tail]

theorem from_suffix {a start d : Nat} (limit : d ≤ a)
    (disclosed : start ≤ a - d) : d ≤ a - start := by omega

/-- One use reveals one suffix per chain. A fresh index has only endpoints. -/
theorem authenticate {K : Type} (code : K → List Nat) (rank : List Nat → K)
    (inv : ∀ z, rank (code z) = z) (w : Nat) (positive : 0 < w)
    (total : ∀ z, (code z).sum = w) (p proposed : K) (used : Bool)
    (visible : Within (code proposed)
       (if used then code p else List.replicate (code proposed).length 0)) :
    used = true ∧ proposed = p := by
  cases used with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at visible
    have h := (monotone_sum visible).1
    simp [total] at h
    omega
  | true =>
    simp only [↓reduceIte] at visible
    have eq := (monotone_sum visible).2 ((total proposed).trans (total p).symm)
    exact ⟨rfl, (inv proposed).symm.trans ((congrArg rank eq).trans (inv p))⟩

/-- One edge per ordered input to an evaluated non-source hash.
    A supplied zero-step chain word is itself an input of the next hash. -/
inductive Below {V : Type} (edge : V → V → Prop) : V → V → Prop where
  | direct {v u} : edge v u → Below edge v u
  | more {v u w} : edge v u → Below edge u w → Below edge v w

theorem backwards {V : Type} {edge : V → V → Prop} {correct shown : V → Prop}
    (localRule : ∀ v u, edge v u → correct v → correct u ∧ shown u)
    {v w : V} (path : Below edge v w) (top : correct v) :
    correct w ∧ shown w := by
  induction path with
  | direct h => exact localRule _ _ h top
  | more h _ ih => exact ih (localRule _ _ h top).1

/-- A base result misses its designated target in the clean game.
    An active override requires an ordered, canonical, visible input tuple. -/
theorem local_rule {V : Type} (edge : V → V → Prop) (correct shown active : V → Prop)
    (miss : ∀ v, ¬active v → ¬correct v)
    (matchInput : ∀ v u, edge v u → active v → correct u ∧ shown u) :
    ∀ v u, edge v u → correct v → correct u ∧ shown u := by
  intro v u e c
  exact matchInput v u e (Classical.byContradiction fun h => miss v h c)

/-- The two traces are linked by the recovered rank. The geometry, visibility
    and exclusion hypotheses are proved for the protocol in the paper. -/
theorem clean_rejection {K V : Type} (code : K → List Nat) (rank : List Nat → K)
    (inv : ∀ z, rank (code z) = z) (w : Nat) (positive : 0 < w)
    (total : ∀ z, (code z).sum = w) (p proposed : K) (used : Bool)
    (edge : V → V → Prop) (correct shown active outer opening : V → Prop)
    (root bottom : V)
    (miss : ∀ v, ¬active v → ¬correct v)
    (matchInput : ∀ v u, edge v u → active v → correct u ∧ shown u)
    (upperPath : ∀ u, outer u → Below edge root u)
    (lowerPath : ∀ u, opening u → Below edge bottom u)
    (exposure : (∀ u, outer u → shown u) → Within (code proposed)
        (if used then code p else List.replicate (code proposed).length 0))
    (join : proposed = p → correct bottom)
    (uncovered : ¬(∀ u, opening u → shown u)) : ¬correct root := by
  intro ok
  have step := local_rule edge correct shown active miss matchInput
  have h := exposure fun u hu => (backwards step (upperPath u hu) ok).2
  have equality := (authenticate code rank inv w positive total p proposed used h).2
  exact uncovered fun u hu => (backwards step (lowerPath u hu) (join equality)).2

/-- The three checksum *remaining* nibbles are listed least significant first. -/
def value16 : List Nat → Nat
  | [] => 0
  | x :: xs => x + 16 * value16 xs

theorem weighted_mono {xs ys : List Nat} (h : Within xs ys) :
    value16 xs ≤ value16 ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => simp
    | cons => simp [Within] at h
  | cons x xs ih =>
    cases ys with
    | nil => simp [Within] at h
    | cons y ys =>
      simp only [Within] at h
      have hx := h.1
      have ht := ih h.2
      simp only [value16]
      omega

/-- For T18 a valid word has data.sum + value16 checksum = 16^3 - 1.
    Even at a fresh index the endpoint-only allowance fits below this cap. -/
theorem checksum_binding {data proposed check candidate : List Nat}
    (valid : proposed.sum + value16 candidate = 4095)
    (available : data.sum + value16 check ≤ 4095)
    (dataLe : Within proposed data) (checkLe : Within candidate check) :
    data.sum + value16 check = 4095 ∧ proposed = data := by
  have h := weighted_mono checkLe
  obtain ⟨m, e⟩ := monotone_sum dataLe
  exact ⟨by omega, e (by omega)⟩

theorem no_checksum_endpoints {data check : List Nat}
    (valid : data.sum + value16 check = 4095)
    (zeroData : data.sum = 0) (zeroCheck : value16 check = 0) : False := by
  omega

#print axioms Compact.checksum_binding

#print axioms Compact.clean_rejection
end Compact
