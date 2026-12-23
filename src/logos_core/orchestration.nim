## The reference orchestration module (DECISIONS I94; RUNTIME §10.1): what a
## host uses to run it, P1-P6.
##
## - P1 `OrchestratorModule`, `OrchestratorBinding`: the module's name and the
##   `direct_static` binding the host registers.
## - P2 `orchestratorStaticSymbols()`: the binding's symbols, for
##   `runtimeRegisterBinding`.
## - P3 `orchestratorDeclaration()`: the `configuration_declaration`, with the
##   package default.
## - P4 `OrchestratorSettings`, `validateSettings`, `encodeSettings`: the
##   value a host provisions (`provisioned_configuration`, G141).
## - P5 `orchestratorNeeds(s)`: what the module calls, for the grants a host
##   gives the orchestration instance.
## - P6 `setOrchestratorDiagnostics(sink)`: where its diagnostic lines go.
##   [G955] With `builtin_orchestrator`, `start` points them at standard error
##   when no sink is set (`setOrchestratorDiagnosticsIfNone`,
##   `standardErrorDiagnostics`).
## - P7 (W3-S; G562-G565) the preparation service: `prepareForStop`,
##   `prepareForShutdown`, `undoPreparation`, `endPreparation` and
##   `cancelPreparation`, with the entries of `orchestration/prepare.nim`.
##   P5's `preparationNeeds(entries)` lists their grants.
##
## The host's `orchestration` field gives the instance the role; the module's
## name confers nothing (RUNTIME l.178-183, G53).

{.push raises: [], gcsafe.}

import results
import ./orchestration/[module, needs, prepare, settings, worker]

export results, settings, needs
export
  setOrchestratorDiagnostics, setOrchestratorDiagnosticsIfNone,
  standardErrorDiagnostics, DiagnosticsSink, OrchestratorInstance,
  ExternalRecoveryPredicate, setExternalRecoveryPredicate
export
  Preparation, PreparationUndo, PreparationOutcomeKind, PreparationOutcome,
  PreparationReport, validatePreparations, validatePrepareGrace, entryFor,
  DefaultPrepareGraceMs, MaxPrepareGraceMs, QuiesceLimitMs, HandoffMs

proc orchestratorStaticSymbols*(): seq[(string, pointer)] =
  ## [I94] P2: the exported symbols of the `lcn_orchestrator` binding.
  lcnOrchestratorStaticSymbols()

# P7: the preparation service (W3-S) -------------------------------------------------------
#
# [IMPL-DECISION G565] Each call blocks its caller for at most its bound plus
# `HandoffMs`, on the caller's own clock: a worker that hangs is an
# unavailable service (RUNTIME l.3740), and the stop or shutdown that follows
# is never held. Any thread may call, the orchestrator's own worker excepted;
# a Runtime-owned thread may too, since nothing in a phase waits for the
# caller. `available: false` comes at once when no operational reference
# orchestrator is registered for `runtimeId`, when the entries break a check
# (`validatePreparations`, the line naming it), or when the orchestrator is
# stopping. Only `prepared` means anything was done; the requester stops or
# shuts down whatever the report says (RUN-1079).
#
# [IMPL-DECISION G562; planning's ruling (a), Fable's check §9] The entries
# are protected input: a requester passes the entries of its composed
# deployment configuration (logosd: the daemon configuration's, W3-S.3), never
# anything taken from a command's arguments or a caller's request.
# `validatePreparations` is the one check, with two callers: the requester when
# it loads its configuration (so a bad entry shows before the first stop), and
# P7 again here, which refuses the whole request with the reason, so a phase
# never runs on part of it. The orchestrator keeps a phase's entries until the
# phase ends (`undoPreparation`, `endPreparation` take none), never durably.

proc invalid(what: string, e: string): PreparationReport =
  diag(what & ": the preparations are invalid: " & e)
  PreparationReport(available: false)

proc prepareForStop*(
    runtimeId, module, instance: string, preparations: openArray[Preparation]
): PreparationReport =
  ## [IMPL-DECISION G564] Before an explicit stop the requester sends itself:
  ## the instance's entry (else its module's) is called, bounded by its
  ## `deadlineMs`. No entry: `not-applicable`, with no call.
  validatePreparations(preparations).isOkOr:
    return invalid("prepareForStop", error)
  let e = preparations.entryFor(module, instance)
  var payload: seq[byte]
  payload.putText(module)
  payload.putText(instance)
  payload.packPreparations(preparations)
  requestPreparation(
    runtimeId, rqStop, payload, (if e.isSome: e.get.deadlineMs else: 0)
  )

proc prepareForShutdown*(
    runtimeId: string,
    preparations: openArray[Preparation],
    prepareGraceMs = DefaultPrepareGraceMs,
): PreparationReport =
  ## [IMPL-DECISION G563] Before the deployment's own shutdown request: every
  ## instance with an entry, dependents first, at most 16 at once, within
  ## `prepareGraceMs` counted from this call; each call's deadline is cut to
  ## what is left of it. The orchestrator quiesces from now (no start or
  ## recovery) until `endPreparation`, its own destroy, or 60 s after the
  ## report. A second call while a phase is served joins it.
  validatePreparations(preparations).isOkOr:
    return invalid("prepareForShutdown", error)
  validatePrepareGrace(prepareGraceMs).isOkOr:
    return invalid("prepareForShutdown", error)
  var payload: seq[byte]
  payload.packPreparations(preparations)
  payload.putInt(prepareGraceMs)
  requestPreparation(runtimeId, rqShutdown, payload, prepareGraceMs)

proc undoPreparation*(runtimeId, module, instance: string): PreparationReport =
  ## [IMPL-DECISION G564, G565] After a stop that was refused, or whose
  ## outcome is unknown, following a `prepared` or `timed-out` outcome: the
  ## `undo` of the entry that stop's preparation used, kept by the
  ## orchestrator since, bounded by its `deadlineMs`. Any other instance:
  ## `not-applicable`, with no call; with no `undo` the line says the module
  ## stays prepared. A failed undo is an outcome and a line, never an error.
  var payload: seq[byte]
  payload.putText(module)
  payload.putText(instance)
  requestPreparation(runtimeId, rqUndo, payload, 0, undoOf = instance)

proc endPreparation*(
    runtimeId: string, prepareGraceMs = DefaultPrepareGraceMs
): PreparationReport =
  ## [IMPL-DECISION G563, G565] A shutdown phase that no shutdown followed (its
  ## request was refused): quiescing ends, and each member of the last phase
  ## whose outcome was `prepared` or `timed-out` gets the `undo` of the entry
  ## the phase used, prerequisites first, within `prepareGraceMs` from this
  ## call.
  validatePrepareGrace(prepareGraceMs).isOkOr:
    return invalid("endPreparation", error)
  var payload: seq[byte]
  payload.putInt(prepareGraceMs)
  requestPreparation(runtimeId, rqEnd, payload, prepareGraceMs)

proc cancelPreparation*(runtimeId: string) =
  ## [IMPL-DECISION G563] A second signal, after the shutdown was requested: a
  ## waiting `prepareForShutdown` returns at once and the phase's calls are
  ## cancelled. It never waits on the worker.
  cancelShutdownPreparation(runtimeId)

proc updateOrchestratorSettings*(
    runtimeId: string, settings: OrchestratorSettings
): Result[void, string] =
  ## [RDC-F5] Protected host hook: validates and applies updated
  ## `OrchestratorSettings` live to the operational `lcn_orchestrator` worker
  ## for `runtimeId`.
  let bytes = ?encodeSettings(settings)
  updateOrchestratorConfig(runtimeId, bytes)

{.pop.}
