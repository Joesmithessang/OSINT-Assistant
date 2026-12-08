"""Replace saved findings safely without creating user-facing versions."""
import threading
from .cases import open_case
from .engine import now

LOCK = threading.RLock()


def updated_at(report):
    return report.get('reviewed_at') or report['collection']['completed_at']


def save_findings(report, original, root, screenshots=(), attachments=()):
    from .evidence import export
    with LOCK:
        _, current, _ = open_case(root,original['case_id'])
        if current != original:
            raise ValueError('Findings changed while saving. Reopen this indicator and retry.')
        report['case_id'] = original['case_id']
        report['reviewed_at'] = now()
        report.pop('version',None)
        return export(report,root,screenshots,attachments,replace_existing=True)
