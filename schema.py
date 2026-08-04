RENAMES = {"TenantId": "AADTenantId"}

TABLES = {
    "SigninLogs_CL": {
        "source": "SigninLogs.ndjson",
        "columns": {
            "TimeGenerated": "datetime",
            "EventTime": "datetime",          
            "Id": "string",
            "CorrelationId": "string",
            "AADTenantId": "string",
            "UserPrincipalName": "string",
            "UserDisplayName": "string",
            "UserId": "string",
            "AppDisplayName": "string",
            "AppId": "string",
            "IPAddress": "string",
            "LocationDetails": "dynamic",
            "Location": "string",
            "ResultType": "string",
            "ResultDescription": "string",
            "ClientAppUsed": "string",
            "UserAgent": "string",
            "DeviceDetail": "dynamic",
            "ConditionalAccessStatus": "string",
            "AuthenticationRequirement": "string",
            "RiskLevelDuringSignIn": "string",
            "RiskState": "string",
            "RiskDetail": "string",
            "IsInteractive": "boolean",
        },
    },
    "AuditLogs_CL": {
        "source": "AuditLogs.ndjson",
        "columns": {
            "TimeGenerated": "datetime",
            "EventTime": "datetime",          
            "Id": "string",
            "CorrelationId": "string",
            "AADTenantId": "string",
            "OperationName": "string",
            "Category": "string",
            "Result": "string",
            "ResultReason": "string",
            "ActivityDisplayName": "string",
            "InitiatedBy": "dynamic",
            "TargetResources": "dynamic",
        },
    },
    "OfficeActivity_CL": {
        "source": "OfficeActivity.ndjson",
        "columns": {
            "TimeGenerated": "datetime",
            "EventTime": "datetime",         
            "Id": "string",
            "OfficeWorkload": "string",
            "RecordType": "string",
            "Operation": "string",
            "UserId": "string",
            "ClientIP": "string",
            "ResultStatus": "string",
            "Parameters": "dynamic",
            "Folder": "string",
            "OperationCount": "int",
        },
    },
}


def stream_name(table: str) -> str:
    return f"Custom-{table}"


def prepare(record: dict, table: str) -> dict:
    columns = TABLES[table]["columns"]
    out = {}
    for key, value in record.items():
        key = RENAMES.get(key, key)
        if key in columns:
            out[key] = value
    out["EventTime"] = record["TimeGenerated"]
    missing = {"TimeGenerated"} - set(out)
    if missing:
        raise ValueError(f"{table}: record is missing {missing}")
    return out
