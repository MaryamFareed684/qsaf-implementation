"""
domains/domain6_payload_integrity/controls/__init__.py

Registers every control in this domain so the orchestrator can find them.
Order: the signing/verification controls first, lineage and escalation last.
"""

from domains.domain6_payload_integrity.controls.py_001_prompt_hash_signing import PromptHashSigningPY001
from domains.domain6_payload_integrity.controls.py_002_response_payload_signing import ResponsePayloadSigningPY002
from domains.domain6_payload_integrity.controls.py_003_plugin_request_signature import PluginRequestSignaturePY003
from domains.domain6_payload_integrity.controls.py_004_signature_verification_middleware import SignatureVerificationMiddlewarePY004
from domains.domain6_payload_integrity.controls.py_005_nonce_replay_control import NonceReplayControlPY005
from domains.domain6_payload_integrity.controls.py_006_hash_chain_lineage import HashChainLineagePY006
from domains.domain6_payload_integrity.controls.py_007_invalid_signature_escalation import InvalidSignatureEscalationPY007

ALL_CONTROLS = [
    PromptHashSigningPY001(),
    ResponsePayloadSigningPY002(),
    PluginRequestSignaturePY003(),
    SignatureVerificationMiddlewarePY004(),
    NonceReplayControlPY005(),
    HashChainLineagePY006(),
    InvalidSignatureEscalationPY007(),
]
