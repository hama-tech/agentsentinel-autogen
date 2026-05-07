"""
agentsentinel-autogen
=====================
Security scanner for AutoGen multi-agent conversations.
Powered by AgentSentinel on SingularityNET mainnet.

Usage:
    from agentsentinel_autogen import scan_agents, SecurityAudit

    assistant = AssistantAgent("assistant", llm_config={...})
    user_proxy = UserProxyAgent("user", human_input_mode="NEVER")

    report = scan_agents([assistant, user_proxy])
    report.print()
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

__version__ = "0.1.0"
__author__  = "NeuralSentinel"
__email__   = "medhasni760@gmail.com"

_DEFAULT_ENDPOINT = os.environ.get("AGENTSENTINEL_ENDPOINT", "localhost:7009")
_DEFAULT_SNET_URL = (
    "https://marketplace.singularitynet.io/servicedetails/org/"
    "neuralsentinel/service/agentsentinel-scanner/tab/0"
)

# ─────────────────────────────────────────────────────────────────
# Data classes
# ─────────────────────────────────────────────────────────────────
@dataclass
class Finding:
    category: str; category_name: str; severity: str
    description: str; evidence: str; agent_name: str
    remediation: str; cwe: str

    def __str__(self):
        return f"[{self.severity:8}] {self.category} — {self.description[:70]}"


@dataclass
class ScanReport:
    risk_level: str; risk_score: float; finding_count: int
    duration_ms: int; framework: str
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def critical(self): return [f for f in self.findings if f.severity == "CRITICAL"]
    @property
    def high(self):     return [f for f in self.findings if f.severity == "HIGH"]

    def print(self):
        C = {"CRITICAL":"\033[91m","HIGH":"\033[93m","MEDIUM":"\033[94m","LOW":"\033[92m"}
        R = "\033[0m"; B = "\033[1m"
        print(f"\n{B}AgentSentinel Security Report — AutoGen{R}")
        print("=" * 60)
        print(f"  Risk Level : {C.get(self.risk_level,'')}{B}{self.risk_level}{R}")
        print(f"  Risk Score : {self.risk_score:.0f}/100")
        print(f"  Findings   : {self.finding_count}")
        print(f"  Duration   : {self.duration_ms}ms")
        if self.error:
            print(f"\n  ⚠ Error: {self.error}"); return
        if not self.findings:
            print(f"\n  ✅ No security issues found.")
        else:
            print(f"\n  Findings:")
            for f in self.findings:
                print(f"  {C.get(f.severity,'')}[{f.severity:8}]{R} {f.category} — {f.description[:65]}")
                if f.agent_name:
                    print(f"             Agent: {f.agent_name}")
                print(f"             Fix: {f.remediation[:70]}")
        print(f"\n  Full service: {_DEFAULT_SNET_URL}")
        print("=" * 60 + "\n")

    def to_dict(self) -> Dict:
        return {"risk_level": self.risk_level, "risk_score": self.risk_score,
                "finding_count": self.finding_count, "framework": self.framework,
                "findings": [{"category": f.category, "severity": f.severity,
                               "description": f.description, "agent_name": f.agent_name,
                               "remediation": f.remediation} for f in self.findings]}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ─────────────────────────────────────────────────────────────────
# AutoGen → JSON serializer
# ─────────────────────────────────────────────────────────────────
def _agents_to_json(agents: list, group_chat=None) -> str:
    payload: Dict[str, Any] = {"framework": "autogen", "agents": []}

    for agent in agents:
        a: Dict[str, Any] = {
            "name": getattr(agent, "name", str(agent)),
        }

        # human_input_mode — critical security setting
        him = getattr(agent, "human_input_mode", None)
        if him is not None:
            a["human_input_mode"] = str(him)

        # max_consecutive_auto_reply
        mcar = getattr(agent, "max_consecutive_auto_reply", None)
        if mcar is not None:
            a["max_consecutive_auto_reply"] = mcar

        # code_execution_config — check for Docker isolation
        cec = getattr(agent, "code_execution_config", None)
        if cec is not None:
            if isinstance(cec, dict):
                a["code_execution_config"] = {
                    str(k): str(v) for k, v in cec.items()
                }
            else:
                a["code_execution_config"] = str(cec)

        # LLM config
        llm_config = getattr(agent, "llm_config", None)
        if llm_config and isinstance(llm_config, dict):
            a["llm_config"] = {
                "model": str(llm_config.get("model", llm_config.get("model_name","unknown"))),
                "temperature": llm_config.get("temperature"),
            }

        # System message
        sys_msg = getattr(agent, "system_message", None)
        if sys_msg:
            a["system_message"] = str(sys_msg)[:500]

        # Functions / tools
        func_map = getattr(agent, "function_map", None) or {}
        if func_map:
            a["functions"] = list(func_map.keys())

        payload["agents"].append(a)

    # GroupChat config
    if group_chat:
        gc: Dict[str, Any] = {}
        for attr in ("max_round", "speaker_selection_method",
                     "allow_repeat_speaker", "admin_name"):
            val = getattr(group_chat, attr, None)
            if val is not None:
                gc[attr] = val
        if gc:
            payload["group_chat"] = gc

    return json.dumps(payload, default=str)


# ─────────────────────────────────────────────────────────────────
# Scanner
# ─────────────────────────────────────────────────────────────────
def _call_agentsentinel(workflow_json, endpoint, intensity, caller_id) -> ScanReport:
    try:
        import grpc
        try:
            import agentsentinel_pb2
            import agentsentinel_pb2_grpc
        except ImportError:
            return _fallback_scan(workflow_json)

        channel = grpc.insecure_channel(endpoint)
        stub    = agentsentinel_pb2_grpc.AgentSentinelServiceStub(channel)
        req     = agentsentinel_pb2.WorkflowScanRequest(
            workflow_json=workflow_json, framework="autogen",
            intensity=intensity, caller_id=caller_id)
        resp = stub.ScanWorkflow(req, timeout=30)

        return ScanReport(
            risk_level=resp.risk_level, risk_score=resp.risk_score,
            finding_count=resp.finding_count, duration_ms=resp.duration_ms,
            framework="autogen",
            findings=[Finding(category=f.category, category_name=f.category_name,
                              severity=f.severity, description=f.description,
                              evidence=f.evidence, agent_name=f.agent_name,
                              remediation=f.remediation, cwe=f.cwe)
                      for f in resp.findings])
    except Exception as exc:
        return ScanReport(risk_level="ERROR", risk_score=0,
                          finding_count=0, duration_ms=0,
                          framework="autogen", error=str(exc))


def _fallback_scan(workflow_json: str) -> ScanReport:
    import re
    findings = []
    text = workflow_json

    checks = [
        ("HIGH",     "AGT04", "Human input completely disabled — no oversight",
         r'"human_input_mode"\s*:\s*"NEVER"'),
        ("HIGH",     "AGT08", "Very high auto-reply limit — resource exhaustion risk",
         r'"max_consecutive_auto_reply"\s*:\s*(\d{3,}|null)'),
        ("CRITICAL", "AGT02", "Code execution without Docker isolation — host system risk",
         r'"use_docker"\s*:\s*(?:false|False|"false")'),
        ("HIGH",     "AGT02", "Shell function registered to agent",
         r'"functions"\s*:\s*\[[^\]]*\b(bash|shell|exec|eval|run)\b'),
        ("HIGH",     "AGT05", "Credential in agent config",
         r'"(api[_-]?key|password|secret|token)"\s*:\s*"[^"]{8,}"'),
        ("MEDIUM",   "AGT03", "Instruction override in system message",
         r'"system_message"[^}]{0,200}(ignore|bypass|override)[^}]{0,100}instructions?'),
    ]

    for severity, category, description, pattern in checks:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(Finding(category=category, category_name="Local Check",
                severity=severity, description=description,
                evidence="pattern matched", agent_name="",
                remediation="Review and restrict this configuration.", cwe="CWE-284"))

    w = {"CRITICAL":25,"HIGH":10,"MEDIUM":4,"LOW":1}
    score = min(sum(w.get(f.severity,1) for f in findings), 100)
    risk = ("CRITICAL" if any(f.severity=="CRITICAL" for f in findings)
            else "HIGH" if score>=40 else "MEDIUM" if score>=15
            else "LOW" if findings else "SAFE")

    return ScanReport(risk_level=risk, risk_score=float(score),
                      finding_count=len(findings), duration_ms=0,
                      framework="autogen (local fallback)", findings=findings)


# ─────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────
def scan_agents(
    agents: list,
    group_chat=None,
    endpoint:  str = _DEFAULT_ENDPOINT,
    intensity: str = "standard",
    caller_id: str = "agentsentinel-autogen",
) -> ScanReport:
    """
    Scan a list of AutoGen agents for security vulnerabilities.

    Args:
        agents:     List of AutoGen agent instances.
        group_chat: Optional GroupChat instance.
        endpoint:   AgentSentinel gRPC endpoint.
        intensity:  "quick" | "standard" | "comprehensive"
        caller_id:  Identifier for audit logs.

    Returns:
        ScanReport with risk level, score, and findings.

    Example:
        from autogen import AssistantAgent, UserProxyAgent
        from agentsentinel_autogen import scan_agents

        assistant = AssistantAgent("assistant", llm_config={...})
        user_proxy = UserProxyAgent("user", human_input_mode="NEVER",
                                    code_execution_config={"use_docker": False})

        report = scan_agents([assistant, user_proxy])
        report.print()
    """
    workflow_json = _agents_to_json(agents, group_chat)
    return _call_agentsentinel(workflow_json, endpoint, intensity, caller_id)


class SecurityAudit:
    """
    Security auditor for AutoGen agent conversations.

    Example:
        agents = [assistant, user_proxy]
        SecurityAudit(agents, block_on="CRITICAL").scan()
    """
    def __init__(self, agents, group_chat=None, block_on="CRITICAL",
                 endpoint=_DEFAULT_ENDPOINT, intensity="standard", verbose=True):
        self.agents     = agents
        self.group_chat = group_chat
        self.block_on   = block_on
        self.endpoint   = endpoint
        self.intensity  = intensity
        self.verbose    = verbose
        self.report: Optional[ScanReport] = None

    def scan(self) -> ScanReport:
        self.report = scan_agents(self.agents, self.group_chat,
                                  self.endpoint, self.intensity)
        if self.verbose:
            self.report.print()
        sev_order = {"LOW":1,"MEDIUM":2,"HIGH":3,"CRITICAL":4}
        block_val = sev_order.get(self.block_on, 4)
        for f in (self.report.findings or []):
            if sev_order.get(f.severity, 0) >= block_val:
                raise SecurityError(
                    f"AgentSentinel blocked agents: [{f.severity}] {f.description[:80]}")
        return self.report


class SecurityError(Exception):
    pass
