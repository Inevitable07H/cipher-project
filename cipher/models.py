from dataclasses import dataclass, asdict

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    location: str
    evidence: str
    description: str
    remediation: str
    fixable: bool = False

    def to_dict(self):
        return asdict(self)
