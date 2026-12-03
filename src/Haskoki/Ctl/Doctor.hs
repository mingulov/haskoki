{- | @doctor@: failure symptom to cause and fix.

The inventory covers the two legs the release notes call opaque:
null-pointer handling (the 'Haskoki.FFI.Decode' discipline: null
input with length refuses, null output is a size query where the
output is optional and a refusal where the entry mandates the
pointer) and the kept-general-error causes ('keptCause': the
three typed failures the edge keeps general deliberately). A
symptom outside the inventory renders as unknown, never an
invented mapping.
-}
module Haskoki.Ctl.Doctor
  ( diagnose
  , doctorCommand
  , knownSymptoms
  ) where

-- | Every symptom the inventory maps, in help order.
knownSymptoms :: [String]
knownSymptoms =
  [ "null-input"
  , "input-too-large"
  , "null-output"
  , "driver-failure"
  , "invalid-state"
  , "native-failure"
  ]

-- | Map a symptom to its @(cause, fix) pair. 'Nothing' is an
-- unknown symptom: the caller renders it as unknown.
diagnose :: String -> Maybe (String, String)
diagnose symptom = case symptom of
  "null-input" -> Just
    ( "a null input pointer carrying a nonzero length (DecodeNullInput); \
      \the native layer refuses it as CKR_ARGUMENTS_BAD before any dereference"
    , "pass a live pointer for nonzero lengths, or null with a zero length \
      \for empty input"
    )
  "input-too-large" -> Just
    ( "an input length past the 16 MiB bound (DecodeTooLarge), rejected \
      \as CKR_ARGUMENTS_BAD before any dereference"
    , "split the input into bounded calls of at most 16 MiB each"
    )
  "null-output" -> Just
    ( "a null output pointer decodes to a size-query intent (IntentNull) \
      \where the output is optional, whatever the length word reads; the \
      \call reports the required length instead of writing. Where the \
      \entry mandates the pointer, null refuses instead: C_GetObjectSize \
      \with a null pulSize answers CKR_ARGUMENTS_BAD"
    , "for optional outputs this is not an error: read the required \
      \length back, allocate, and recall (two-call pattern). For \
      \mandatory outputs, pass a live pointer"
    )
  "driver-failure" -> Just
    ( "an unclassified driver failure (CryptoFailed); the edge keeps \
      \CKR_GENERAL_ERROR deliberately and the typed failure reaches the \
      \trace sink as the kept cause"
    , "read the trace row's kept cause (function plus typed error) and \
      \repair the driver leg it names"
    )
  "invalid-state" -> Just
    ( "a backend answered invalid-state (CryptoInvalidState); the edge \
      \keeps CKR_GENERAL_ERROR deliberately and the typed reason reaches \
      \the trace sink as the kept cause. Both backends produce exactly \
      \two reasons: a closed backend (post-close stateful work) and a \
      \nested key reference (a key-registry entry holding a reference \
      \instead of material)"
    , "read the trace row's kept cause (function plus typed reason): a \
      \closed backend needs a fresh open; a nested key reference \
      \identifies the failure class, not the entry (the reason \
      \carries no entry id): find the failing call's key and \
      \re-examine its registry entry"
    )
  "native-failure" -> Just
    ( "a native failure the adapters could not classify (CryptoNative); \
      \the edge keeps CKR_GENERAL_ERROR deliberately and the typed \
      \failure reaches the trace sink as the kept cause"
    , "read the trace row's kept cause; check native preconditions \
      \(provider, key material, resources)"
    )
  _ -> Nothing

-- | Run @doctor@ over its argument tail: @(exit, stdout, stderr).
doctorCommand :: [String] -> (Int, String, String)
doctorCommand [] =
  (2, "", "doctor needs a symptom (" ++ unwords knownSymptoms ++ ")\n")
doctorCommand (symptom : _) = case diagnose symptom of
  Just (cause, fix) ->
    (0, "symptom: " ++ symptom ++ "\ncause: " ++ cause ++ "\nfix: " ++ fix ++ "\n", "")
  Nothing ->
    (1, "", "unknown symptom: " ++ symptom ++ "\nknown: " ++ unwords knownSymptoms ++ "\n")
