from parser.parse_events import parse_event, optional_int

FIELDS = dict(
    parent_command_line="ParentCommandLine", integrity_level="IntegrityLevel",
    original_file_name="OriginalFileName", initiated="Initiated",
    destination_hostname="DestinationHostname", query_status="QueryStatus",
    query_results="QueryResults", image_loaded="ImageLoaded", signed="Signed",
    signature="Signature", signature_status="SignatureStatus", device="Device",
    pipe_name="PipeName", event_type="EventType", registry_new_name="NewName",
    creation_utc_time="CreationUtcTime", previous_creation_utc_time="PreviousCreationUtcTime",
    is_executable="IsExecutable", target_user="TargetUser", call_trace="CallTrace",
    start_module="StartModule", start_function="StartFunction", tamper_type="Type",
    wmi_operation="Operation", wmi_consumer="Consumer", wmi_filter="Filter",
    wmi_query="Query", wmi_destination="Destination", hashes="Hashes"
)
EXTRA = {key: "TEXT" for key in FIELDS}
EXTRA.update(target_process_id="INTEGER", parent_process_id="INTEGER")


def normalize(record):
    row = parse_event(record)
    data = row["raw_event"]
    row.update({key: data.get(field) for key, field in FIELDS.items()})
    row["hashes"] = data.get("Hashes") or data.get("Hash")
    for key, field in (("parent_process_id", "ParentProcessId"),
                       ("target_process_id", "TargetProcessId")):
        row[key] = optional_int(data.get(field), key)
    return row
