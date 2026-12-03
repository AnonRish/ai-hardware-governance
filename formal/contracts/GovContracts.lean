/-
  GovContracts — machine-checked assume-guarantee contracts of the governance boundary (ARCHITECTURE.md §16,
  specs/gov_contracts.json). One file, Lean 4 core only: no Mathlib, no `sorry`, no axioms beyond Lean's three
  standard ones (tests/ext_e_compose checks `#print axioms` of every root theorem).

  The blocks are abstract machines over unbounded naturals that mirror the RTL at contract level:
    Gate    cycle_lease_core / cycle_auth_gate   (rtl/flexheg)
    Region  guaranteeable_mem_ctrl, one region   (rtl/flexheg)
    Log     conf_net_logger                      (rtl/interconnect)
    Sys     gov_compose_top                      (rtl/integration)
  Each block's contract is an inductive invariant plus the guarantees it implies; the system theorems C1-C3 hold
  for every input sequence of the untrusted host, and a concrete trace witnesses that normal multi-block operation
  (authorise -> compute -> release / zeroize / reassign -> renew, and a logged frame released) stays reachable.

  Memory is modelled per region: a region's next state depends only on the events aimed at it (assign, release,
  write, completion of its sweep) and on the global reset, clock enable and tamper inputs; the sweep engine's
  timing is left to the environment (any completion schedule). This over-approximates every region of the
  NREG-region controller for per-region properties, which is all C2 needs. The word-level sweep (each word
  zeroed, the pointer, the single write port) is proved on the RTL itself (formal/guaranteeable_mem_ctrl.sby).
-/

namespace Gov

/-! ## Workload classes (specs/protocol_schema.json): codes >= 5 are capabilities (fail-closed default). -/

def isCap (c : Nat) : Bool := decide (5 ≤ c)

/-! ## Lease gate (cycle_lease_core) -/

inductive GState where
  | boot | keyload | stalled | auth | fused
  deriving DecidableEq, Repr

/-- A lease as presented by the ACG1 receiver: `ok` stands for every check of the receiver and the core
    (format, MAC under K_gate, chip, profile, mode, canonical form, ruleset, firmware, fresh ID). -/
structure Lease where
  ok : Bool
  cycles : Nat
  quota : Nat
  deriving Repr

def noLease : Lease := ⟨false, 0, 0⟩

structure GateIn where
  rst : Bool := false          -- functional (warm) reset asserted in this cycle
  tamperTrip : Bool := false
  suspend : Bool := false
  floorWe : Bool := false
  keyLock : Bool := false      -- key_lock with a non-zero key
  lease : Option Lease := none
  wlValid : Bool := false
  wlClass : Nat := 0
  deriving Repr

structure Gate where
  st : GState
  rem : Nat
  quota : Nat
  tamperQ : Bool               -- always-on latch (reset only at battery connection)
  fuse : Bool                  -- the physical fuse: set by the burn request, never cleared
  floorLoaded : Bool
  -- ghost accounting of the lease in force (the formal shadow counters of cycle_lease_core)
  alloc : Nat
  capAlloc : Nat
  used : Nat
  capUsed : Nat
  deriving Repr

def Gate.init : Gate := ⟨.boot, 0, 0, false, false, false, 0, 0, 0, 0⟩

def Gate.fused (s : Gate) : Bool := s.tamperQ || s.fuse

def Gate.computeEn (s : Gate) (i : GateIn) : Bool :=
  !i.rst && s.st == .auth && decide (s.rem ≠ 0) && !i.tamperTrip && !s.fused

def Gate.execEn (s : Gate) (i : GateIn) : Bool :=
  s.computeEn i && i.wlValid && (!isCap i.wlClass || decide (s.quota ≠ 0))

def Gate.capExec (s : Gate) (i : GateIn) : Bool := s.execEn i && isCap i.wlClass

def Gate.accepts (s : Gate) (i : GateIn) : Bool :=
  i.lease.isSome && !i.rst && (i.lease.getD noLease).ok && decide (0 < (i.lease.getD noLease).cycles) &&
    decide ((i.lease.getD noLease).quota ≤ (i.lease.getD noLease).cycles) &&
    (s.st == .stalled || s.st == .auth) && !i.tamperTrip && !i.suspend && !s.fused

/-- One clock edge. The always-on latch and the fuse are updated in every cycle, also under reset. The ghost
    counters charge every enabled cycle (also the one in which a suspension is sampled), as the RTL shadow
    counters do; the cycle in which a lease is accepted is charged to no lease. -/
def Gate.step (s : Gate) (i : GateIn) : Gate :=
  if i.rst then
    ⟨.boot, 0, 0, s.tamperQ || i.tamperTrip, s.fuse || s.tamperQ, false, 0, 0, 0, 0⟩
  else if i.tamperTrip || s.fused then
    { s with st := .fused, rem := 0, quota := 0, tamperQ := s.tamperQ || i.tamperTrip,
             fuse := s.fuse || s.tamperQ }
  else if s.st == .boot then { s with st := .keyload }
  else if s.st == .keyload then
    { s with st := (if i.keyLock && s.floorLoaded then .stalled else .keyload),
             floorLoaded := s.floorLoaded || i.floorWe }
  else if s.st == .fused then { s with rem := 0, quota := 0 }
  else if i.suspend then
    { s with st := .stalled, rem := 0, quota := 0,
             used := (if s.computeEn i then s.used + 1 else s.used),
             capUsed := (if s.capExec i then s.capUsed + 1 else s.capUsed) }
  else if s.accepts i then
    { s with st := .auth, rem := (i.lease.getD noLease).cycles, quota := (i.lease.getD noLease).quota,
             alloc := (i.lease.getD noLease).cycles, capAlloc := (i.lease.getD noLease).quota,
             used := 0, capUsed := 0 }
  else if s.computeEn i then
    { s with st := (if s.rem = 1 then .stalled else .auth), rem := s.rem - 1,
             quota := (if s.capExec i then s.quota - 1 else s.quota), used := s.used + 1,
             capUsed := (if s.capExec i then s.capUsed + 1 else s.capUsed) }
  else s

/-- GATE.* — the gate's contract, as an inductive invariant. -/
structure Gate.Inv (s : Gate) : Prop where
  authRem : s.st = .auth → s.rem ≠ 0
  authBook : s.st = .auth → s.used + s.rem = s.alloc
  authCap : s.st = .auth → s.capUsed + s.quota = s.capAlloc
  idleRem : s.st ≠ .auth → s.rem = 0
  usedLe : s.used ≤ s.alloc
  capLe : s.capUsed ≤ s.capAlloc
  fusedState : s.fused = true → s.st = .boot ∨ s.st = .fused
  fusedLatched : s.st = .fused → s.fused = true
  floorBeforeLock : s.st = .stalled ∨ s.st = .auth → s.floorLoaded = true

theorem Gate.inv_init : Gate.Inv Gate.init := by
  constructor <;> simp [Gate.init, Gate.fused]

/-- GATE.G_a: compute only with lease cycles left, never while fused or tripped, never under reset. -/
theorem Gate.compute_safe (s : Gate) (i : GateIn) (h : s.computeEn i = true) :
    s.st = .auth ∧ s.rem ≠ 0 ∧ s.fused = false ∧ i.tamperTrip = false ∧ i.rst = false := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> simp_all [Gate.computeEn]

/-- GATE.G_d: capabilities execution needs compute_en and a non-zero quota. -/
theorem Gate.cap_needs_quota (s : Gate) (i : GateIn) (h : s.capExec i = true) :
    s.quota ≠ 0 ∧ s.computeEn i = true := by
  unfold Gate.capExec Gate.execEn at h
  cases hq : decide (s.quota ≠ 0) <;> cases hc : isCap i.wlClass <;> cases he : s.computeEn i <;>
    simp_all

/-- No compute (and no capabilities execution) outside AUTH, when fused, tripped or in reset. -/
theorem Gate.compute_off (s : Gate) (i : GateIn)
    (h : s.st ≠ .auth ∨ s.fused = true ∨ i.tamperTrip = true ∨ i.rst = true) :
    s.computeEn i = false ∧ s.capExec i = false := by
  have hce : s.computeEn i = false := by
    cases hc : s.computeEn i with
    | false => rfl
    | true =>
      have := Gate.compute_safe s i hc
      rcases h with h | h | h | h <;> simp_all
  refine ⟨hce, ?_⟩
  cases hx : s.capExec i with
  | false => rfl
  | true =>
    have := (Gate.cap_needs_quota s i hx).2
    simp_all

/-- GATE.G_inv: the contract is preserved by every input (including resets, tamper, any lease). -/
theorem Gate.inv_step (s : Gate) (i : GateIn) (h : s.Inv) : (s.step i).Inv := by
  obtain ⟨hA, hB, hB2, hC, hD, hE, hF, hG, hH⟩ := h
  -- functional reset
  by_cases hr : i.rst = true
  · rw [Gate.step, if_pos hr]
    constructor <;> simp [Gate.fused]
  -- tamper now, a latched tamper or a burned fuse: FUSED
  by_cases ht : (i.tamperTrip || s.fused) = true
  · rw [Gate.step, if_neg hr, if_pos ht]
    constructor
    · intro h; cases h
    · intro h; cases h
    · intro h; cases h
    · intro _; rfl
    · exact hD
    · exact hE
    · intro _; exact Or.inr rfl
    · intro _
      show ((s.tamperQ || i.tamperTrip) || (s.fuse || s.tamperQ)) = true
      cases h1 : s.tamperQ <;> cases h2 : s.fuse <;> cases h3 : i.tamperTrip <;> simp_all [Gate.fused]
    · intro h; rcases h with h | h <;> cases h
  have hfz : s.fused = false := by
    cases h1 : s.fused with
    | false => rfl
    | true => simp [h1] at ht
  -- BOOT -> KEYLOAD
  by_cases hb : (s.st == GState.boot) = true
  · rw [Gate.step, if_neg hr, if_neg ht, if_pos hb]
    have hb' : s.st = .boot := by simpa using hb
    constructor
    · intro h; cases h
    · intro h; cases h
    · intro h; cases h
    · intro _
      apply hC
      rw [hb']
      intro h; cases h
    · exact hD
    · exact hE
    · intro h
      have : s.fused = true := h
      simp [this] at hfz
    · intro h; cases h
    · intro h; rcases h with h | h <;> cases h
  -- KEYLOAD: floors, then lock
  by_cases hk : (s.st == GState.keyload) = true
  · rw [Gate.step, if_neg hr, if_neg ht, if_neg hb, if_pos hk]
    have hk' : s.st = .keyload := by simpa using hk
    have hrem : s.rem = 0 := by
      apply hC
      rw [hk']
      intro h; cases h
    by_cases hl : (i.keyLock && s.floorLoaded) = true
    · rw [if_pos hl]
      have hfl : s.floorLoaded = true := by simp_all
      constructor
      · intro h; cases h
      · intro h; cases h
      · intro h; cases h
      · intro _; exact hrem
      · exact hD
      · exact hE
      · intro h
        have : s.fused = true := h
        simp [this] at hfz
      · intro h; cases h
      · intro _
        show (s.floorLoaded || i.floorWe) = true
        simp [hfl]
    · rw [if_neg hl]
      constructor
      · intro h; cases h
      · intro h; cases h
      · intro h; cases h
      · intro _; exact hrem
      · exact hD
      · exact hE
      · intro h
        have : s.fused = true := h
        simp [this] at hfz
      · intro h; cases h
      · intro h; rcases h with h | h <;> cases h
  -- FUSED state without a latched tamper is impossible
  by_cases hfu : (s.st == GState.fused) = true
  · exfalso
    have : s.fused = true := hG (by simpa using hfu)
    simp [this] at hfz
  have hsa : s.st = .stalled ∨ s.st = .auth := by
    cases h1 : s.st <;> simp_all
  have hfl : s.floorLoaded = true := hH hsa
  -- suspension: the lease is discarded; the sampled cycle is charged to the ghost counters
  by_cases hs : i.suspend = true
  · rw [Gate.step, if_neg hr, if_neg ht, if_neg hb, if_neg hk, if_neg hfu, if_pos hs]
    constructor
    · intro h; cases h
    · intro h; cases h
    · intro h; cases h
    · intro _; rfl
    · show (if s.computeEn i = true then s.used + 1 else s.used) ≤ s.alloc
      by_cases hce : s.computeEn i = true
      · rw [if_pos hce]
        have hs' := Gate.compute_safe s i hce
        have h1 := hB hs'.1
        have h2 := hs'.2.1
        omega
      · rw [if_neg hce]
        exact hD
    · show (if s.capExec i = true then s.capUsed + 1 else s.capUsed) ≤ s.capAlloc
      by_cases hcx : s.capExec i = true
      · rw [if_pos hcx]
        have hq := Gate.cap_needs_quota s i hcx
        have hs' := Gate.compute_safe s i hq.2
        have h1 := hB2 hs'.1
        have h2 := hq.1
        omega
      · rw [if_neg hcx]
        exact hE
    · intro h
      have : s.fused = true := h
      simp [this] at hfz
    · intro h; cases h
    · intro _; exact hfl
  -- an accepted lease replaces the previous one
  by_cases ha : s.accepts i = true
  · rw [Gate.step, if_neg hr, if_neg ht, if_neg hb, if_neg hk, if_neg hfu, if_neg hs, if_pos ha]
    have hcyc : 0 < (i.lease.getD noLease).cycles := by simp_all [Gate.accepts]
    constructor
    · intro _
      show (i.lease.getD noLease).cycles ≠ 0
      omega
    · intro _
      show 0 + (i.lease.getD noLease).cycles = (i.lease.getD noLease).cycles
      omega
    · intro _
      show 0 + (i.lease.getD noLease).quota = (i.lease.getD noLease).quota
      omega
    · intro h; exact (h rfl).elim
    · exact Nat.zero_le _
    · exact Nat.zero_le _
    · intro h
      have : s.fused = true := h
      simp [this] at hfz
    · intro h; cases h
    · intro _; exact hfl
  -- an enabled cycle consumes one lease cycle (and one quota cycle for a capabilities operation)
  by_cases hce : s.computeEn i = true
  · rw [Gate.step, if_neg hr, if_neg ht, if_neg hb, if_neg hk, if_neg hfu, if_neg hs, if_neg ha, if_pos hce]
    have hs' := Gate.compute_safe s i hce
    have hrem := hs'.2.1
    have hbk := hB hs'.1
    have hbk2 := hB2 hs'.1
    have hcq : s.capExec i = true → s.quota ≠ 0 := fun hx => (Gate.cap_needs_quota s i hx).1
    constructor
    · intro h
      show s.rem - 1 ≠ 0
      by_cases h1 : s.rem = 1
      · simp [h1] at h
      · omega
    · intro h
      show s.used + 1 + (s.rem - 1) = s.alloc
      omega
    · intro h
      show (if s.capExec i = true then s.capUsed + 1 else s.capUsed) +
          (if s.capExec i = true then s.quota - 1 else s.quota) = s.capAlloc
      by_cases hcx : s.capExec i = true
      · rw [if_pos hcx, if_pos hcx]
        have := hcq hcx
        omega
      · rw [if_neg hcx, if_neg hcx]
        omega
    · intro h
      show s.rem - 1 = 0
      by_cases h1 : s.rem = 1
      · omega
      · simp [h1] at h
    · show s.used + 1 ≤ s.alloc
      omega
    · show (if s.capExec i = true then s.capUsed + 1 else s.capUsed) ≤ s.capAlloc
      by_cases hcx : s.capExec i = true
      · rw [if_pos hcx]
        have := hcq hcx
        omega
      · rw [if_neg hcx]
        exact hE
    · intro h
      have : s.fused = true := h
      simp [this] at hfz
    · intro h
      by_cases h1 : s.rem = 1
      · simp [h1] at h
      · simp [h1] at h
    · intro _; exact hfl
  · rw [Gate.step, if_neg hr, if_neg ht, if_neg hb, if_neg hk, if_neg hfu, if_neg hs, if_neg ha, if_neg hce]
    exact ⟨hA, hB, hB2, hC, hD, hE, hF, hG, hH⟩

/-- Without a reset or an accepted lease, the ghost counters advance exactly with compute_en / capabilities
    execution, in every branch of the step function. -/
theorem Gate.used_step (s : Gate) (i : GateIn) (hr : i.rst = false) (ha : s.accepts i = false) :
    (s.step i).used = s.used + (if s.computeEn i then 1 else 0) ∧
    (s.step i).capUsed = s.capUsed + (if s.capExec i then 1 else 0) := by
  have hr' : ¬ i.rst = true := by simp [hr]
  have ha' : ¬ s.accepts i = true := by simp [ha]
  by_cases ht : (i.tamperTrip || s.fused) = true
  · have hoff : s.computeEn i = false ∧ s.capExec i = false := by
      apply Gate.compute_off
      cases h1 : i.tamperTrip <;> cases h2 : s.fused <;> simp_all
    rw [Gate.step, if_neg hr', if_pos ht]
    simp [hoff.1, hoff.2]
  by_cases hb : (s.st == GState.boot) = true
  · have hoff : s.computeEn i = false ∧ s.capExec i = false := by
      apply Gate.compute_off
      left
      have hb' : s.st = .boot := by simpa using hb
      rw [hb']
      intro h; cases h
    rw [Gate.step, if_neg hr', if_neg ht, if_pos hb]
    simp [hoff.1, hoff.2]
  by_cases hk : (s.st == GState.keyload) = true
  · have hoff : s.computeEn i = false ∧ s.capExec i = false := by
      apply Gate.compute_off
      left
      have hk' : s.st = .keyload := by simpa using hk
      rw [hk']
      intro h; cases h
    rw [Gate.step, if_neg hr', if_neg ht, if_neg hb, if_pos hk]
    simp [hoff.1, hoff.2]
  by_cases hfu : (s.st == GState.fused) = true
  · have hoff : s.computeEn i = false ∧ s.capExec i = false := by
      apply Gate.compute_off
      left
      have hfu' : s.st = .fused := by simpa using hfu
      rw [hfu']
      intro h; cases h
    rw [Gate.step, if_neg hr', if_neg ht, if_neg hb, if_neg hk, if_pos hfu]
    simp [hoff.1, hoff.2]
  by_cases hs : i.suspend = true
  · rw [Gate.step, if_neg hr', if_neg ht, if_neg hb, if_neg hk, if_neg hfu, if_pos hs]
    constructor
    · show (if s.computeEn i = true then s.used + 1 else s.used) = s.used + (if s.computeEn i then 1 else 0)
      split <;> simp
    · show (if s.capExec i = true then s.capUsed + 1 else s.capUsed) =
          s.capUsed + (if s.capExec i then 1 else 0)
      split <;> simp
  by_cases hce : s.computeEn i = true
  · rw [Gate.step, if_neg hr', if_neg ht, if_neg hb, if_neg hk, if_neg hfu, if_neg hs, if_neg ha',
      if_pos hce]
    constructor
    · show s.used + 1 = s.used + (if s.computeEn i then 1 else 0)
      rw [if_pos hce]
    · show (if s.capExec i = true then s.capUsed + 1 else s.capUsed) =
          s.capUsed + (if s.capExec i then 1 else 0)
      split <;> simp
  · have hcx : s.capExec i = false := by
      cases hx : s.capExec i with
      | false => rfl
      | true => exact absurd (Gate.cap_needs_quota s i hx).2 hce
    rw [Gate.step, if_neg hr', if_neg ht, if_neg hb, if_neg hk, if_neg hfu, if_neg hs, if_neg ha',
      if_neg hce]
    simp [hcx, hce]

/-- GATE.G_b: a fused gate stays fused in every later cycle, through any reset. -/
theorem Gate.fused_mono (s : Gate) (i : GateIn) (h : s.fused = true) : (s.step i).fused = true := by
  have h' : s.tamperQ = true ∨ s.fuse = true := by simpa [Gate.fused] using h
  by_cases hr : i.rst = true
  · rw [Gate.step, if_pos hr]
    rcases h' with h' | h' <;> simp [Gate.fused, h']
  have ht : (i.tamperTrip || s.fused) = true := by simp [h]
  rw [Gate.step, if_neg hr, if_pos ht]
  rcases h' with h' | h' <;> simp [Gate.fused, h']

/-! ## Guaranteeable Memory (one region of guaranteeable_mem_ctrl) -/

structure Region where
  owned : Bool
  owner : Nat
  dirty : Bool
  pending : Bool                -- scheduled for (or under) zeroization
  secret : Bool                 -- ghost: the region holds a non-zero word (physical memory: survives resets)
  deriving Repr

inductive MemCtl where
  | nop
  | assign (owner : Nat)
  | release
  deriving Repr

def MemCtl.assignTag : MemCtl → Option Nat
  | .assign o => some o
  | _ => Option.none

def MemCtl.isRelease : MemCtl → Bool
  | .release => true
  | _ => false

structure MemIn where
  rst : Bool := false           -- controller reset (warm or partial)
  clkEn : Bool := true          -- host clock enable
  tamper : Bool := false        -- tamper_fused from the gate
  ctl : MemCtl := .nop         -- guarantee-processor control port
  write : Option (Nat × Nat) := none  -- (requester tag, value) of a write aimed at this region
  auth : Bool := false          -- the gate's exec_en
  sweepDone : Bool := false     -- the engine completes a full sweep of this region now
  deriving Repr

/-- Power-up: contents unknown (`content`), so the region is dirty and scheduled for zeroization. -/
def Region.init (content : Bool) : Region := ⟨false, 0, true, true, content⟩

def Region.grant (r : Region) (i : MemIn) : Bool :=
  i.write.isSome && i.clkEn && !i.rst && i.auth && !i.tamper && r.owned && !r.pending &&
    (r.owner == (i.write.getD (0, 0)).1)

def Region.assignOk (r : Region) (i : MemIn) : Bool :=
  (i.ctl.assignTag).isSome && i.clkEn && !i.rst && !i.tamper && !r.owned && !r.dirty && !r.pending &&
    decide ((i.ctl.assignTag).getD 0 ≠ 0)

def Region.releaseOk (r : Region) (i : MemIn) : Bool :=
  i.ctl.isRelease && i.clkEn && !i.rst && !i.tamper && r.owned

def Region.step (r : Region) (i : MemIn) : Region :=
  if i.rst then { r with owned := false, owner := 0, dirty := true, pending := true }
  else if !i.clkEn then r
  else if i.tamper then
    (if i.sweepDone && r.pending then
      { r with owned := false, owner := 0, pending := false, dirty := false, secret := false }
    else
      { r with owned := false, owner := 0, pending := r.pending || r.owned || r.dirty,
               dirty := r.dirty || r.owned })
  else if i.sweepDone && r.pending then { r with pending := false, dirty := false, secret := false }
  else if r.grant i then
    { r with dirty := true, secret := r.secret || decide ((i.write.getD (0, 0)).2 ≠ 0) }
  else if r.assignOk i then { r with owned := true, owner := (i.ctl.assignTag).getD 0 }
  else if r.releaseOk i then { r with owned := false, owner := 0, pending := true, dirty := true }
  else r

/-- GM.* — the region contract, as an inductive invariant. -/
structure Region.Inv (r : Region) : Prop where
  cleanZero : r.dirty = false → r.secret = false
  pendingDirty : r.pending = true → r.dirty = true
  ownedFree : r.owned = true → r.pending = false
  ownedTag : r.owned = true → r.owner ≠ 0
  freeTag : r.owned = false → r.owner = 0
  freeClean : r.owned = false → r.pending = false → r.dirty = false

theorem Region.inv_init (c : Bool) : (Region.init c).Inv := by
  constructor <;> simp [Region.init]

theorem Region.inv_step (r : Region) (i : MemIn) (h : r.Inv) : (r.step i).Inv := by
  obtain ⟨h1, h2, h3, h3b, h4, h5⟩ := h
  unfold Region.step
  split
  · constructor <;> simp_all
  split
  · exact ⟨h1, h2, h3, h3b, h4, h5⟩
  split
  · split
    · constructor <;> simp_all
    · rename_i _ _ _ hs
      constructor
      · intro hd; cases ho : r.owned <;> cases hdd : r.dirty <;> simp_all
      · intro _; cases hp : r.pending <;> cases ho : r.owned <;> cases hdd : r.dirty <;> simp_all
      · simp
      · simp
      · simp
      · intro _ hp; cases ho : r.owned <;> cases hdd : r.dirty <;> cases hpp : r.pending <;> simp_all
  split
  · constructor <;> simp_all
  split
  · rename_i _ _ _ _ hg
    have ho : r.owned = true := by simp_all [Region.grant]
    have hp : r.pending = false := by simp_all [Region.grant]
    constructor <;> simp_all
  split
  · rename_i _ _ _ _ _ ha
    have ho : r.owned = false := by simp_all [Region.assignOk]
    have hd : r.dirty = false := by simp_all [Region.assignOk]
    have hp : r.pending = false := by simp_all [Region.assignOk]
    have ht : (i.ctl.assignTag).getD 0 ≠ 0 := by simp_all [Region.assignOk]
    constructor <;> simp_all
  split
  · constructor <;> simp_all
  · exact ⟨h1, h2, h3, h3b, h4, h5⟩

/-- GM.G1 (C2): a region is handed to an owner only when it holds no data. -/
theorem Region.assign_clean (r : Region) (i : MemIn) (h : r.Inv) (ha : r.assignOk i = true) :
    r.secret = false := by
  have hd : r.dirty = false := by simp_all [Region.assignOk]
  exact h.cleanZero hd

/-- GM.G2: a write is granted only to the owner tag, only with exec_en, never under tamper. -/
theorem Region.grant_owner (r : Region) (i : MemIn) (hg : r.grant i = true) :
    r.owned = true ∧ r.owner = (i.write.getD (0, 0)).1 ∧ i.auth = true ∧ i.tamper = false := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> simp_all [Region.grant]

/-! ## Confidential network logger (conf_net_logger), at frame level -/

inductive LState where
  | idle | rx | hash | log | tx | drop | halt
  deriving DecidableEq, Repr

structure LogIn where
  rst : Bool := false
  clkEn : Bool := true
  tamper : Bool := false
  netEn : Bool := false
  txByte : Bool := false        -- a byte accepted from the node in this cycle
  txLast : Bool := false
  overflow : Bool := false      -- the byte does not fit (frame longer than MAXLEN)
  hashDone : Bool := false      -- the hasher is no longer busy
  logReady : Bool := false
  egReady : Bool := false
  egLast : Bool := false        -- the byte released now is the frame's last
  deriving Repr

structure Log where
  st : LState
  logged : Nat
  released : Nat
  loggedCur : Bool              -- ghost: this frame's record was accepted by the log
  deriving Repr

def Log.init : Log := ⟨.idle, 0, 0, false⟩

def Log.egValid (l : Log) (i : LogIn) : Bool :=
  i.clkEn && !i.rst && !i.tamper && i.netEn && l.st == .tx

def Log.logValid (l : Log) (i : LogIn) : Bool := i.clkEn && !i.rst && !i.tamper && l.st == .log

def Log.step (l : Log) (i : LogIn) : Log :=
  if i.rst then Log.init
  else if !i.clkEn then l
  else if i.tamper then { l with st := .halt, loggedCur := false }
  else
    match l.st with
    | .idle => if i.txByte then { l with st := .rx, loggedCur := false } else l
    | .rx =>
      if i.overflow then { l with st := .drop }
      else if i.txByte && i.txLast then { l with st := .hash } else l
    | .hash => if i.hashDone then { l with st := .log } else l
    | .log => if i.logReady then { l with st := .tx, logged := l.logged + 1, loggedCur := true } else l
    | .tx =>
      if i.netEn && i.egReady && i.egLast then
        { l with st := .idle, released := l.released + 1, loggedCur := false }
      else l
    | .drop => if i.txByte && i.txLast then { l with st := .idle } else l
    | .halt => l

/-- LOG.* — the logger contract, as an inductive invariant. -/
structure Log.Inv (l : Log) : Prop where
  relLe : l.released ≤ l.logged
  atMostOne : l.logged ≤ l.released + 1
  txLogged : l.st = .tx → l.loggedCur = true
  txCount : l.st = .tx → l.logged = l.released + 1
  quiet : l.st ≠ .tx → l.st ≠ .halt → l.logged = l.released
  curOnlyTx : l.loggedCur = true → l.st = .tx

theorem Log.inv_init : Log.init.Inv := by
  constructor <;> simp [Log.init]

theorem Log.inv_step (l : Log) (i : LogIn) (h : l.Inv) : (l.step i).Inv := by
  obtain ⟨h1, h2, h3, h3b, h4, h5⟩ := h
  unfold Log.step
  split
  · exact Log.inv_init
  split
  · exact ⟨h1, h2, h3, h3b, h4, h5⟩
  split
  · constructor <;> (try simp_all) <;> omega
  split <;> (try split) <;> (try split) <;> constructor <;> (try simp_all) <;> omega

/-- LOG.G1: a byte leaves only after this frame's log record was accepted. -/
theorem Log.egress_logged (l : Log) (i : LogIn) (h : l.Inv) (he : l.egValid i = true) :
    l.loggedCur = true := by
  have hst : l.st = .tx := by simp_all [Log.egValid]
  exact h.txLogged hst

/-- LOG.G3: tamper blocks egress and logging. -/
theorem Log.tamper_quiet (l : Log) (i : LogIn) (ht : i.tamper = true) :
    l.egValid i = false ∧ l.logValid i = false := by
  simp [Log.egValid, Log.logValid, ht]

/-! ## The composed boundary (gov_compose_top) -/

/-- Untrusted host inputs: MMIO writes, raw datapath issue, clock enables, warm and partial resets. -/
structure Host where
  wlWrite : Option (Bool × Nat) := none   -- MMIO 0x00: workload declaration
  memWrite : Option Nat := none           -- MMIO 0x01 aimed at the observed region: the value only
  netByte : Bool := false                 -- MMIO 0x02 (accepted by the logger this cycle)
  netLast : Bool := false
  privWrite : Option (Nat × Nat) := none  -- MMIO 0x10-0x17 (address, data): read-only, counted only
  dpIssue : Bool := false
  dpClkEn : Bool := false
  gmClkEn : Bool := true
  netClkEn : Bool := true
  warmRst : Bool := false
  gmRst : Bool := false
  netRst : Bool := false
  deriving Repr

/-- Guarantee-processor inputs (trusted) and the environment of the boundary. -/
structure Gp where
  floorWe : Bool := false
  keyLock : Bool := false
  lease : Option Lease := none
  memCtl : MemCtl := .nop
  tenant : Option Nat := none             -- write of the active-tenant register
  netEn : Bool := false
  sweepDone : Bool := false               -- the memory engine completes a sweep of the observed region
  hashDone : Bool := false
  logReady : Bool := false
  egReady : Bool := false
  egLast : Bool := false
  overflow : Bool := false
  tamperTrip : Bool := false
  suspend : Bool := false
  deriving Repr

structure Sys where
  gate : Gate
  mem : Region
  log : Log
  tenant : Nat                            -- active-tenant register (written only by the guarantee processor)
  wlValid : Bool
  wlClass : Nat
  privCount : Nat
  ops : Nat                               -- ghost: datapath operations since the last accepted lease
  capOps : Nat
  deriving Repr

def Sys.init (content : Bool) : Sys :=
  ⟨Gate.init, Region.init content, Log.init, 0, false, 0, 0, 0, 0⟩

def Sys.gateIn (s : Sys) (h : Host) (g : Gp) : GateIn :=
  { rst := h.warmRst, tamperTrip := g.tamperTrip, suspend := g.suspend, floorWe := g.floorWe,
    keyLock := g.keyLock, lease := g.lease, wlValid := s.wlValid, wlClass := s.wlClass }

def Sys.memIn (s : Sys) (h : Host) (g : Gp) : MemIn :=
  { rst := h.warmRst || h.gmRst, clkEn := h.gmClkEn, tamper := s.gate.fused, ctl := g.memCtl,
    write := h.memWrite.map (fun v => (s.tenant, v)), auth := s.gate.execEn (s.gateIn h g),
    sweepDone := g.sweepDone }

def Sys.logIn (s : Sys) (h : Host) (g : Gp) : LogIn :=
  { rst := h.warmRst || h.netRst, clkEn := h.netClkEn, tamper := s.gate.fused, netEn := g.netEn,
    txByte := h.netByte, txLast := h.netLast, overflow := g.overflow, hashDone := g.hashDone,
    logReady := g.logReady, egReady := g.egReady, egLast := g.egLast }

def Sys.opFire (s : Sys) (h : Host) (g : Gp) : Bool := h.dpIssue && h.dpClkEn && s.gate.execEn (s.gateIn h g)

def Sys.capOpFire (s : Sys) (h : Host) (g : Gp) : Bool := s.opFire h g && isCap s.wlClass

def Sys.step (s : Sys) (h : Host) (g : Gp) : Sys :=
  { gate := s.gate.step (s.gateIn h g)
    mem := s.mem.step (s.memIn h g)
    log := s.log.step (s.logIn h g)
    tenant := (if h.warmRst then 0 else g.tenant.getD s.tenant)
    wlValid := (if h.warmRst then false else (h.wlWrite.map Prod.fst).getD s.wlValid)
    wlClass := (if h.warmRst then 0 else (h.wlWrite.map Prod.snd).getD s.wlClass)
    privCount := (if h.warmRst then 0 else if h.privWrite.isSome then s.privCount + 1 else s.privCount)
    ops := (if h.warmRst || s.gate.accepts (s.gateIn h g) then 0
            else if s.opFire h g then s.ops + 1 else s.ops)
    capOps := (if h.warmRst || s.gate.accepts (s.gateIn h g) then 0
               else if s.capOpFire h g then s.capOps + 1 else s.capOps) }

/-- The composed invariant: every block's contract plus the datapath accounting. -/
structure Sys.Inv (s : Sys) : Prop where
  gate : s.gate.Inv
  mem : s.mem.Inv
  log : s.log.Inv
  opsLe : s.ops ≤ s.gate.used
  capOpsLe : s.capOps ≤ s.gate.capUsed

theorem Sys.inv_init (c : Bool) : (Sys.init c).Inv :=
  ⟨Gate.inv_init, Region.inv_init c, Log.inv_init, Nat.le_refl 0, Nat.le_refl 0⟩

theorem Sys.opFire_compute (s : Sys) (h : Host) (g : Gp) (hf : s.opFire h g = true) :
    s.gate.computeEn (s.gateIn h g) = true := by
  simp_all [Sys.opFire, Gate.execEn]

theorem Sys.capOpFire_capExec (s : Sys) (h : Host) (g : Gp) (hf : s.capOpFire h g = true) :
    s.gate.capExec (s.gateIn h g) = true := by
  simp_all [Sys.capOpFire, Sys.opFire, Gate.capExec, Sys.gateIn]

theorem Sys.inv_step (s : Sys) (h : Host) (g : Gp) (hi : s.Inv) : (s.step h g).Inv := by
  obtain ⟨hg, hm, hl, ho, hc⟩ := hi
  refine ⟨Gate.inv_step _ _ hg, Region.inv_step _ _ hm, Log.inv_step _ _ hl, ?_, ?_⟩
  · show (if h.warmRst || s.gate.accepts (s.gateIn h g) then 0
          else if s.opFire h g then s.ops + 1 else s.ops) ≤ (s.gate.step (s.gateIn h g)).used
    split
    · exact Nat.zero_le _
    · rename_i hn
      have hr : (s.gateIn h g).rst = false := by simp_all [Sys.gateIn]
      have ha : s.gate.accepts (s.gateIn h g) = false := by simp_all
      rw [(Gate.used_step _ _ hr ha).1]
      split
      · rename_i hf
        rw [if_pos (Sys.opFire_compute s h g hf)]
        omega
      · split <;> omega
  · show (if h.warmRst || s.gate.accepts (s.gateIn h g) then 0
          else if s.capOpFire h g then s.capOps + 1 else s.capOps) ≤ (s.gate.step (s.gateIn h g)).capUsed
    split
    · exact Nat.zero_le _
    · rename_i hn
      have hr : (s.gateIn h g).rst = false := by simp_all [Sys.gateIn]
      have ha : s.gate.accepts (s.gateIn h g) = false := by simp_all
      rw [(Gate.used_step _ _ hr ha).2]
      split
      · rename_i hf
        rw [if_pos (Sys.capOpFire_capExec s h g hf)]
        omega
      · split <;> omega

/-- Reachable states of the composed boundary under arbitrary host, guarantee-processor and environment inputs. -/
inductive Sys.Reach : Sys → Prop where
  | init (c : Bool) : Sys.Reach (Sys.init c)
  | step (s : Sys) (h : Host) (g : Gp) : Sys.Reach s → Sys.Reach (s.step h g)

theorem Sys.reach_inv (s : Sys) (hr : s.Reach) : s.Inv := by
  induction hr with
  | init c => exact Sys.inv_init c
  | step s h g _ ih => exact Sys.inv_step s h g ih

/-- C1 (raw-instruction / partial-reset bypass immunity): in every reachable state and for every host input, a
    datapath operation fires only under compute_en (lease cycles left, not fused, not tripped, no reset), a
    capabilities operation only with quota left, and the operations since the last accepted lease never exceed
    that lease's cycles or capabilities quota. -/
theorem C1_bypass_immunity (s : Sys) (hr : s.Reach) (h : Host) (g : Gp) :
    (s.opFire h g = true → s.gate.computeEn (s.gateIn h g) = true ∧ s.gate.rem ≠ 0 ∧ s.gate.fused = false) ∧
    (s.capOpFire h g = true → s.gate.quota ≠ 0) ∧
    s.ops ≤ s.gate.alloc ∧ s.capOps ≤ s.gate.capAlloc := by
  have hi := Sys.reach_inv s hr
  refine ⟨?_, ?_, Nat.le_trans hi.opsLe hi.gate.usedLe, Nat.le_trans hi.capOpsLe hi.gate.capLe⟩
  · intro hf
    have hce := Sys.opFire_compute s h g hf
    have hs := Gate.compute_safe _ _ hce
    exact ⟨hce, hs.2.1, hs.2.2.1⟩
  · intro hf
    exact (Gate.cap_needs_quota _ _ (Sys.capOpFire_capExec s h g hf)).1

/-- C1 (non-interference): the gate's next state does not depend on any host input except the warm reset —
    not on MMIO addresses or data (privileged-looking registers included), raw issue, clock enables or partial
    resets. (The declared workload class reaches the gate only through the WL register, i.e. from the state.) -/
theorem C1_mmio_noninterference (s : Sys) (h₁ h₂ : Host) (g : Gp) (hrst : h₁.warmRst = h₂.warmRst) :
    (s.step h₁ g).gate = (s.step h₂ g).gate := by
  simp [Sys.step, Sys.gateIn, hrst]

/-- C2 (cross-block erasure before re-allocation): in every reachable state, a region is handed to a new
    owner only when it holds no data, and a granted access carries the guarantee processor's tenant tag and the
    gate's exec_en. -/
theorem C2_erasure_before_reallocation (s : Sys) (hr : s.Reach) (h : Host) (g : Gp) :
    (s.mem.assignOk (s.memIn h g) = true → s.mem.secret = false) ∧
    (s.mem.grant (s.memIn h g) = true →
      s.mem.owner = s.tenant ∧ s.gate.execEn (s.gateIn h g) = true ∧ s.gate.fused = false) := by
  have hi := Sys.reach_inv s hr
  refine ⟨fun ha => Region.assign_clean _ _ hi.mem ha, fun hg => ?_⟩
  have hgo := Region.grant_owner _ _ hg
  cases hw : h.memWrite with
  | none => simp [Region.grant, Sys.memIn, hw] at hg
  | some v =>
    refine ⟨?_, ?_, ?_⟩
    · have := hgo.2.1
      simp_all [Sys.memIn]
    · have := hgo.2.2.1
      simp_all [Sys.memIn]
    · have := hgo.2.2.2
      simp_all [Sys.memIn]

/-- C3 (tamper-to-network/compute dominance): once fused, no compute, no renewal, no datapath operation, no
    memory grant or assignment, no egress or log record — for every input — and fused forever after. -/
theorem C3_tamper_dominance (s : Sys) (h : Host) (g : Gp) (hf : s.gate.fused = true) :
    s.gate.computeEn (s.gateIn h g) = false ∧ s.gate.accepts (s.gateIn h g) = false ∧
    s.opFire h g = false ∧ s.mem.grant (s.memIn h g) = false ∧ s.mem.assignOk (s.memIn h g) = false ∧
    s.log.egValid (s.logIn h g) = false ∧ s.log.logValid (s.logIn h g) = false ∧
    (s.step h g).gate.fused = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, Gate.fused_mono _ _ hf⟩ <;>
    simp [Gate.computeEn, Gate.accepts, Sys.opFire, Gate.execEn, Region.grant, Region.assignOk,
      Sys.memIn, Log.egValid, Log.logValid, Sys.logIn, hf]

/-! ## Non-vacuity: a concrete trace of normal multi-block operation -/

def run (s : Sys) : List (Host × Gp) → Sys
  | [] => s
  | (h, g) :: rest => run (s.step h g) rest

def lease1 : Lease := ⟨true, 5, 2⟩
def lease2 : Lease := ⟨true, 7, 0⟩

/-- Boot, restore floors, lock, accept lease 1, declare class 5, assign the region to tenant 11, compute and
    write, release, zeroize, reassign to tenant 22, renew with lease 2; a frame is logged and released. -/
def coverTrace : List (Host × Gp) :=
  [ ({}, {}),
    ({}, { floorWe := true, sweepDone := true }),
    ({}, { keyLock := true }),
    ({ wlWrite := some (true, 5) }, { lease := some lease1, tenant := some 11, memCtl := .assign 11 }),
    ({ dpIssue := true, dpClkEn := true, memWrite := some 9, netByte := true }, {}),
    ({ dpIssue := true, dpClkEn := true, netByte := true, netLast := true }, { memCtl := .release }),
    ({}, { sweepDone := true, hashDone := true }),
    ({}, { memCtl := .assign 22, tenant := some 22, logReady := true }),
    ({}, { lease := some lease2, netEn := true, egReady := true, egLast := true }) ]

/-- The witness, checked fact by fact: authorised, two capabilities-class operations fired under lease 1, the
    region was written by tenant 11 (so it held data), released, zeroized and handed to tenant 22 with no data
    in it, the lease was renewed, and one frame was logged and then released. -/
def coverFinal : Sys := run (Sys.init true) coverTrace
def coverAfterCompute : Sys := run (Sys.init true) (coverTrace.take 6)
def coverAfterWrite : Sys := run (Sys.init true) (coverTrace.take 5)

theorem cover_renewed : coverFinal.gate.st = .auth ∧ coverFinal.gate.alloc = 7 := by decide
theorem cover_reassigned_clean :
    coverFinal.mem.owned = true ∧ coverFinal.mem.owner = 22 ∧ coverFinal.mem.secret = false := by decide
theorem cover_frame_logged_then_released : coverFinal.log.logged = 1 ∧ coverFinal.log.released = 1 := by
  decide
theorem cover_computed : coverAfterCompute.ops = 2 ∧ coverAfterCompute.capOps = 2 := by decide
theorem cover_written_by_first_tenant :
    coverAfterWrite.mem.secret = true ∧ coverAfterWrite.mem.owner = 11 := by decide

end Gov
