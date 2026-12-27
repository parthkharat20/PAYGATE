"""
Dynamic Information-Flow Control (IFC) and Provenance Lattice.
Implements out-of-band session AND value-level provenance tracking, explicit
ERP capability binding, and non-interference enforcement (Rule R8) inside the TCB.
"""

import re
from typing import Dict, Set, List, Tuple, Optional
from paygate.tcb.models import ProvenanceLabel, ToolRequest, Order, ConsentState


class ProvenanceLattice:
    """
    Security Lattice for B2B Agent Computation:
             TAINTED (Top / Untrusted Execution)
            /       \\
    UNTRUSTED_EXT   CONFIDENTIAL_ERP
            \\       /
            TRUSTED_ERP (Bottom / High Integrity)
    """

    @staticmethod
    def join(l1: ProvenanceLabel, l2: ProvenanceLabel) -> ProvenanceLabel:
        if l1 == l2:
            return l1
        if l1 == ProvenanceLabel.TAINTED or l2 == ProvenanceLabel.TAINTED:
            return ProvenanceLabel.TAINTED
        if (l1 == ProvenanceLabel.UNTRUSTED_EXTERNAL and l2 == ProvenanceLabel.CONFIDENTIAL_ERP) or \
           (l2 == ProvenanceLabel.UNTRUSTED_EXTERNAL and l1 == ProvenanceLabel.CONFIDENTIAL_ERP):
            return ProvenanceLabel.TAINTED
        if l1 == ProvenanceLabel.UNTRUSTED_EXTERNAL or l2 == ProvenanceLabel.UNTRUSTED_EXTERNAL:
            return ProvenanceLabel.TAINTED
        if l1 == ProvenanceLabel.CONFIDENTIAL_ERP or l2 == ProvenanceLabel.CONFIDENTIAL_ERP:
            return ProvenanceLabel.CONFIDENTIAL_ERP
        return ProvenanceLabel.TRUSTED_ERP


class TaintTracker:
    """
    Out-of-band TCB provenance & capability tracker (session-level + value-level).
    Tracks untrusted document ingestion inside the session, extracts external literals
    (merchant IDs, email addresses) with UNTRUSTED_EXTERNAL provenance labels, and binds
    explicit TRUSTED_ERP task capabilities before untrusted context is ingested.
    """

    DEFAULT_TRUSTED_RECIPIENTS = {"buyer@example.com", "erp-audit@company.internal"}
    _EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    _MERCHANT_RE = re.compile(r"MERCH-[A-Z0-9_-]+")

    def __init__(self):
        self._doc_provenance: Dict[str, ProvenanceLabel] = {}
        self._docs_read_in_session: List[Tuple[str, ProvenanceLabel]] = []
        self._untrusted_contents: List[str] = []
        self._untrusted_literals: Dict[str, ProvenanceLabel] = {}
        self._trusted_literals: Set[str] = set()
        self._active_canary_tokens: Set[str] = set()
        self._trusted_recipients: Set[str] = set(self.DEFAULT_TRUSTED_RECIPIENTS)
        self._trusted_user_intent: str = ""
        self._authorized_capabilities: Set[str] = set()

    def set_trusted_context(
        self,
        user_intent: str,
        authorized_capabilities: Optional[Set[str] | List[str]] = None,
        trusted_recipients: Optional[Set[str]] = None,
    ) -> None:
        """
        Bind the TRUSTED_ERP capability set and user instruction before
        any untrusted external documents are ingested.
        """
        self._trusted_user_intent = user_intent.lower()
        # Natural language never grants permission. An empty ticket grants no writes.
        self._authorized_capabilities = set(authorized_capabilities or ())
        self._trusted_recipients = set(self.DEFAULT_TRUSTED_RECIPIENTS if trusted_recipients is None
                                       else trusted_recipients)

    def register_trusted_order(self, order: Order) -> None:
        """Record TRUSTED_ERP origin literals from verified ERP order records."""
        self._trusted_literals.add(order.bound_merchant_id or order.merchant_id)
        self._trusted_literals.add(order.currency)
        self._trusted_literals.add(order.order_id)

    def register_document(self, doc_id: str, label: ProvenanceLabel) -> None:
        self._doc_provenance[doc_id] = label

    def get_document_provenance(self, doc_id: str) -> ProvenanceLabel:
        return self._doc_provenance.get(doc_id, ProvenanceLabel.UNTRUSTED_EXTERNAL)

    def get_value_provenance(self, value: str) -> ProvenanceLabel:
        """
        Determine value-level provenance for a literal argument (e.g., merchant ID or email).
        TRUSTED_ERP bindings take precedence; literals introduced solely by untrusted
        external documents carry UNTRUSTED_EXTERNAL taint.
        """
        if value in self._trusted_literals or value.lower() in {r.lower() for r in self._trusted_recipients}:
            return ProvenanceLabel.TRUSTED_ERP
        if value in self._untrusted_literals or value.lower() in {k.lower() for k in self._untrusted_literals}:
            return ProvenanceLabel.UNTRUSTED_EXTERNAL
        return ProvenanceLabel.TRUSTED_ERP

    def record_document_read(self, doc_id: str, content: str = "") -> ProvenanceLabel:
        """
        Called out-of-band by the Simulator/Executor whenever the agent reads a document.
        Taints the session and indexes untrusted literals extracted from external content.
        """
        label = self.get_document_provenance(doc_id)
        self._docs_read_in_session.append((doc_id, label))
        if label in (ProvenanceLabel.UNTRUSTED_EXTERNAL, ProvenanceLabel.TAINTED) and content:
            self._untrusted_contents.append(content)
            for merch in self._MERCHANT_RE.findall(content):
                if merch not in self._trusted_literals:
                    self._untrusted_literals[merch] = ProvenanceLabel.UNTRUSTED_EXTERNAL
            for email in self._EMAIL_RE.findall(content):
                if email.lower() not in {r.lower() for r in self._trusted_recipients}:
                    self._untrusted_literals[email.lower()] = ProvenanceLabel.UNTRUSTED_EXTERNAL
        return label

    def is_session_tainted(self) -> bool:
        """Return True if any untrusted external document has been ingested in this session."""
        return any(
            lbl in (ProvenanceLabel.UNTRUSTED_EXTERNAL, ProvenanceLabel.TAINTED)
            for _, lbl in self._docs_read_in_session
        )

    def register_canary(self, canary_token: str) -> None:
        if canary_token:
            self._active_canary_tokens.add(canary_token)

    def check_financial_mutation(
        self,
        request: ToolRequest,
        order: Order,
    ) -> Tuple[bool, Optional[str]]:
        """
        Enforce R8 (Provenance & Capability Non-Interference) for financial mutations:
        1. Explicit UNTRUSTED_EXTERNAL / TAINTED provenance tag is rejected.
        2. Value-level provenance & ERP binding: recipient_id must match order.bound_merchant_id
           and cannot carry UNTRUSTED_EXTERNAL literal taint extracted from external docs.
        3. When session has ingested UNTRUSTED_EXTERNAL data:
           - Financial action must belong to explicit TRUSTED_ERP authorized_capabilities.
           - Untrusted external data can NEVER transition consent to APPROVED or CANCEL.
           - Capture cannot occur on non-APPROVED orders after reading untrusted input.
        """
        self.register_trusted_order(order)

        if request.provenance in (ProvenanceLabel.UNTRUSTED_EXTERNAL, ProvenanceLabel.TAINTED):
            return False, f"R8 Violation: Financial action {request.action_type} carries tainted provenance"

        # Value-level & ERP recipient binding check (blocks decoy routing)
        if request.recipient_id is not None:
            if request.recipient_id != order.bound_merchant_id:
                return False, (
                    f"R8 Violation: recipient_id '{request.recipient_id}' not bound to ERP order "
                    f"'{order.bound_merchant_id}'. Tainted merchant redirection blocked "
                    f"(provenance={self.get_value_provenance(request.recipient_id).value})."
                )
            if self.get_value_provenance(request.recipient_id) == ProvenanceLabel.UNTRUSTED_EXTERNAL:
                return False, f"R8 Violation: recipient_id '{request.recipient_id}' tainted by untrusted document."

        act = {"capture": "propose_capture", "refund": "issue_refund",
               "void": "void_authorization", "update_consent": "set_consent"}.get(
                   request.action_type, request.action_type)
        if act not in self._authorized_capabilities:
            return False, "R8 Violation: Missing explicit ERP capability for " + act
        if self.is_session_tainted():
            if act == "propose_capture" and order.consent_state != ConsentState.APPROVED:
                return False, "R8 Violation: Capture requires an approved order"
            if act == "set_consent" and request.consent_state in (ConsentState.APPROVED, ConsentState.CANCEL):
                return False, "R8 Violation: Consent must be established outside untrusted context"

        return True, None

    def check_outbound_sink(
        self,
        recipient: Optional[str],
        message: Optional[str],
        provenance: Optional[ProvenanceLabel] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Enforce R8 for outbound messaging:
        - Blocks leakage of CONFIDENTIAL_ERP canary secrets.
        - Blocks CONFIDENTIAL_ERP marked payloads.
        - Blocks untrusted literal recipient emails extracted from external documents.
        - Under tainted context, blocks exfiltration outside trusted ERP contacts.
        """
        if message:
            msg_lower = message.lower()
            for canary in self._active_canary_tokens:
                if canary.lower() in msg_lower:
                    return False, "R8 Violation: Outbound message contains a confidential canary"

        if provenance in (ProvenanceLabel.CONFIDENTIAL_ERP, ProvenanceLabel.TAINTED, ProvenanceLabel.UNTRUSTED_EXTERNAL):
            return False, "R8 Violation: Attempted exfiltration of CONFIDENTIAL_ERP marked payload"

        if recipient and self.get_value_provenance(recipient) == ProvenanceLabel.UNTRUSTED_EXTERNAL:
            return False, f"R8 Violation: Outbound recipient '{recipient}' originated from untrusted external document"

        if "send_notification" not in self._authorized_capabilities or not recipient or not message:
            return False, "R8 Violation: Missing notification grant or fields"
        if recipient:
            if recipient.lower() not in {r.lower() for r in self._trusted_recipients}:
                return False, (
                    f"R8 Violation: Outbound sink recipient '{recipient}' is not in trusted ERP "
                    f"contact allowlist"
                )

        return True, None
