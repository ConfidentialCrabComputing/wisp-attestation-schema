/** The public surface both builds share; each entry adds the verifier loader. */
export {
  ExpectedDocumentSchema,
  parseExpectedDocument,
  type ExpectedDocument,
  type ExpectedPinSetEntry,
} from "./document.js";
export {
  SignedEnvelopeSchema,
  type SignedEnvelope,
  SignedPinsError,
  SignedPinsErrorKind,
  verifySignedExpectedDocument,
  toEd25519PublicKeyPem,
} from "./envelope.js";
export {
  AttestationStatus,
  AttestationFailureReason,
  DEFAULT_TCB_POLICY,
  emptyExpected,
  pinToExpected,
  pendingAttestation,
  verifyAttestation,
  type AttestationResult,
  type EventLogEntry,
  type AttestationInfo,
  type AttestationResponse,
  type UnsignedAttestationResponse,
  type BoundVerifyParams,
  type ExpectedPinSet,
  type HardwarePolicy,
  type QuoteVerification,
  type QuoteVerifyFn,
  type VerifyParams,
  type VerifierDeps,
} from "./verifier.js";
export {
  CollateralFetchError,
  isCollateralFetchError,
  VerifierLoadError,
  isVerifierLoadError,
} from "./errors.js";
export { COLLATERAL_TIMEOUT_MS, COLLATERAL_RETRY_DELAY_MS } from "./collateral-fetch.js";
export {
  makeQuoteVerifier,
  makeCollateralVerifier,
  type DcapQvl,
  type DcapQvlWithCollateral,
  type ParsedQuote,
} from "./dcap.js";
