"""Validated analyst corrections and additional named findings."""
import copy
from .abuseipdb_manual import LABELS


def apply_edits(record):
    overrides = record.get('field_overrides', {})
    if not isinstance(overrides, dict) or len(overrides) > 30:
        raise ValueError('Invalid field corrections')
    if overrides and record['source'] != 'abuseipdb':
        raise ValueError('This provider has no extracted fields to correct')
    allowed = set(LABELS) - {'report_text', 'parse_warnings', 'ipAddress'}
    if set(overrides) - allowed:
        raise ValueError('Unknown extracted field correction')
    counts = {'abuseConfidenceScore', 'totalReports', 'numDistinctUsers'}
    for key, value in overrides.items():
        if value is None:
            continue
        if key in counts:
            if type(value) is not int or not 0 <= value <= (100 if key == 'abuseConfidenceScore' else 2**53 - 1):
                raise ValueError('Invalid number for ' + LABELS[key])
        elif key == 'isWhitelisted':
            if type(value) is not bool:
                raise ValueError('Whitelisted IP must be Yes, No or Not recorded')
        elif not isinstance(value, str) or len(value) > 12000:
            raise ValueError('Invalid text for ' + LABELS[key])
    if overrides:
        record['parsed_fields'] = copy.deepcopy(record.get('fields', {}))
        record['fields'].update(overrides)
    record['field_overrides'] = overrides
    custom = record.get('custom_fields', [])
    if not isinstance(custom, list) or len(custom) > 30:
        raise ValueError('Add at most 30 custom fields')
    reserved = {str(k).casefold() for k in record.get('fields', {})}
    reserved.update(str(v).casefold() for v in record.get('field_labels', {}).values())
    seen = set()
    for item in custom:
        if not isinstance(item, dict) or set(item) != {'key', 'value', 'include_in_notes'}:
            raise ValueError('Custom fields need a name, value and notes selection')
        key, value = item['key'], item['value']
        if not isinstance(key, str) or not key.strip() or len(key) > 100 or any(ord(c) < 32 for c in key):
            raise ValueError('Enter a custom field name of 1–100 characters')
        key = key.strip()
        if key.casefold() in reserved or key.casefold() in seen:
            raise ValueError('Duplicate field name: ' + key + '. Edit the existing field instead.')
        if not isinstance(value, str) or len(value) > 12000 or type(item['include_in_notes']) is not bool:
            raise ValueError('Invalid custom field value or notes selection')
        item['key'] = key
        seen.add(key.casefold())
    record['custom_fields'] = custom
