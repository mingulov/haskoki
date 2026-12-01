{- | @doctor@: failure symptom to cause and fix.

The inventory covers the two legs the release notes call opaque:
null-pointer handling (the 'Haskoki.FFI.Decode' discipline: null
input with length refuses, null output is a size query) and the
kept-general-error causes ('keptCause': the three typed failures
the edge keeps general deliberately). A symptom outside the
inventory renders as unknown, never an invented mapping.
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
      \whatever the length word reads; the call reports the required \
      \length instead of writing"
    , "not an error: read the required length back, allocate, and recall \
      \(two-call pattern)"
    )
  "driver-failure" -> Just
    ( "an unclassified driver failure (CryptoFailed); the edge keeps \
      \CKR_GENERAL_ERROR deliberately and the typed failure reaches the \
      \trace sink as the kept cause"
    , "read the trace row's kept cause (function plus typed error) and \
      \repair the driver leg it names"
    )
  "invalid-state" -> Just
    ( "an operation used outside its valid state reached the driver \
      \(CryptoInvalidState); the edge keeps CKR_GENERAL_ERROR deliberately \
      \and the typed failure reaches the trace sink as the kept cause"
    , "check the operation lifecycle (initialize before use, one active \
      \operation per session); the trace row names the function"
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
