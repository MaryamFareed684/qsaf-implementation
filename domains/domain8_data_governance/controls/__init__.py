"""
domains/domain8_data_governance/controls/__init__.py

Registers every control in this domain so the orchestrator can find them.
All seven share ONE retention state (the ledger and the stores the host registers):
    from domains.domain8_data_governance.common import default_state
    default_state().register_store("conversation", my_store_adapter)
"""

from domains.domain8_data_governance.controls.dg_001_prompt_response_ttl import PromptResponseTTLDG001
from domains.domain8_data_governance.controls.dg_002_embedding_store_expiry import EmbeddingStoreExpiryDG002
from domains.domain8_data_governance.controls.dg_003_data_classification_tagging import DataClassificationTaggingDG003
from domains.domain8_data_governance.controls.dg_004_log_retention_governance import LogRetentionGovernanceDG004
from domains.domain8_data_governance.controls.dg_005_right_to_erase import RightToEraseDG005
from domains.domain8_data_governance.controls.dg_006_retention_aware_monitoring import RetentionAwareMonitoringDG006
from domains.domain8_data_governance.controls.dg_007_sensitive_data_auto_deletion import SensitiveDataAutoDeletionDG007

ALL_CONTROLS = [
    PromptResponseTTLDG001(),
    EmbeddingStoreExpiryDG002(),
    DataClassificationTaggingDG003(),
    LogRetentionGovernanceDG004(),
    RightToEraseDG005(),
    RetentionAwareMonitoringDG006(),
    SensitiveDataAutoDeletionDG007(),
]
