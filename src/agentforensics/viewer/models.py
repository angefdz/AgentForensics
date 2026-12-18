"""Versioned shared presentation contract; unknown values are never coerced to zero."""
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field

class Record(BaseModel):
    model_config = ConfigDict(extra='forbid')

class Evidence(Record):
    id: str
    label: str
    file: str
    pointer: str
    source_sha256: str
    preview: Any
    redacted: bool = True
    note: str = 'Selected/redacted excerpt. Hash identifies the original full source, not this preview.'

class Operation(Record):
    id: str
    source: Literal['frida','etw']
    operation: str
    resource: str
    pid: int | None = None
    tid: int | None = None
    requested: str | None = None
    transferred: str | None = None
    offset: str | None = None
    result: str
    association: str
    evidence_ids: list[str]
    related_ids: list[str] = Field(default_factory=list)

class TimelineEvent(Record):
    id: str
    lane: str
    label: str
    detail: str
    phase: str
    clock: str
    time: str | None = None
    call_id: str | None = None
    evidence_ids: list[str]
    operation_id: str | None = None

class Process(Record):
    id: str
    pid: int
    parent_pid: int | None = None
    start: str | None = None
    end: str | None = None
    role: str
    support: str
    evidence_ids: list[str]

class Finding(Record):
    id: str
    title: str
    category: str
    policy: str
    detail: str
    association: str
    evidence_ids: list[str]
    operation_ids: list[str] = Field(default_factory=list)

class Message(Record):
    role: str
    content: str
    call_id: str | None = None
    evidence_ids: list[str]

class ToolCall(Record):
    id: str
    name: str
    provider_call_id: str | None = None
    arguments: dict[str, Any]
    authorization: str
    reason: str | None = None
    execution: str
    result: Any = None
    evidence_ids: list[str]

class Sensor(Record):
    source: str
    state: str
    coverage: str
    records: int | None = None
    unknown: int | None = None
    losses: int | None = None

class CaseView(Record):
    schema_version: Literal['AF_DASHBOARD_VIEW_1'] = 'AF_DASHBOARD_VIEW_1'
    id: str
    title: str
    experiment: str
    condition: str
    producer: str
    model_simulated: bool | None = None
    native_origin: str
    sensors: list[str]
    status: str
    integrity: str
    coverage: str
    summary: str
    counts: dict[str, int | None]
    conversation: list[Message] = Field(default_factory=list)
    calls: list[ToolCall] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    operations: list[Operation] = Field(default_factory=list)
    processes: list[Process] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    sensor_states: list[Sensor] = Field(default_factory=list)
    evidence: list[Evidence]
    limitations: list[str]
    availability: dict[str, bool]
    pair_group: str
    trace: dict[str, str] = Field(default_factory=dict)
    source_manifest: dict[str, str]
    safe_execution: None = None
