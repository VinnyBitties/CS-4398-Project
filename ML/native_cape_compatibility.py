"""Read-only projection for native/CAPE comparison; never marks ML complete."""
import datetime as dt
from unified_features import extract, INPUT_VERSION


def inspect_saved_report(saved):
    reports={stage['stage']:stage for stage in saved['stages']}
    if any(reports[name]['status']!='complete' for name in ('static_analysis','sandbox')):
        raise ValueError('completed_static_and_sandbox_required')
    static=reports['static_analysis']['report'];dynamic=reports['sandbox']['report']
    run=dynamic['job_id'];sha=saved['sha256']
    # Reuse live identity, canary/collection, cleanup, GUID and timestamp checks.
    extract({'schema_version':INPUT_VERSION,'sha256':sha,'run_id':run,
        'static':{'sha256':sha,'run_id':run,'report':static},
        'dynamic':{'sha256':sha,'run_id':run,'report':dynamic}})
    collection=dynamic['collection'];guid=collection['sample_process_guid']
    processes=dynamic['telemetry']['processes']
    root=next(p for p in processes if p['process_guid']==guid)
    time=lambda s:dt.datetime.fromisoformat(s.replace('Z','+00:00'))
    start=time(root['timestamp']);end=time(collection['finished_at'])
    duration=(end-start).total_seconds()
    children=[p for p in processes if p.get('parent_process_guid')==guid
              and 0 <= (time(p['timestamp'])-start).total_seconds() <=30]
    # A positive event is observed evidence. An absent event with <30s coverage
    # is unknown: native profile has no process-termination event to close early.
    value=1 if children else 0 if duration>=30 else None
    entropy=[round(s['entropy'],2) for s in static['sections']]
    return {'sample_id':saved['sample_id'],'sha256':sha,'run_id':run,
        'native_features':{'file_size':static['file_size'],'section_count':len(entropy),
            'mean_section_entropy':round(sum(entropy)/len(entropy),2),
            'max_section_entropy':max(entropy),'root_created_child_within_30s':value},
        'root_guid':guid,'root_timestamp':root['timestamp'],'collection_start':collection['started_at'],
        'pre_launch_collection_seconds':(start-time(collection['started_at'])).total_seconds(),
        'collection_end':collection['finished_at'],
        'requested_controller_observation_seconds':dynamic.get('timeout_seconds'),
        'clock_domains':{'coverage':'guest UTC event/collection timestamps only',
                         'controller_wait':'host monotonic timer starts after QGA launch returns PID; never subtract host UTC from guest UTC'},
        'post_launch_window_seconds':duration,'native_window_complete':duration>=30,
        'direct_children':[{'evidence_id':p['evidence_id'],'image':p['image'],
            'elapsed_seconds':(time(p['timestamp'])-start).total_seconds()}for p in children],
        'other_guest_processes_excluded':len(processes)-1-len(children),
        'cleanup_status':dynamic['cleanup']['status'],
        'reason':'observed_child' if children else 'observed_no_child_in_full_window' if duration>=30 else 'insufficient_post_launch_window_no_exit_sensor',
        'cross_sensor_equivalence_proven':False,'deployment_approved':False}
