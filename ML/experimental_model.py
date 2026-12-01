"""Explicitly experimental inference; never supplies a security verdict."""
import hashlib
import io
import math
from pathlib import Path

from unified_features import extract, InputError
from unified_model import unavailable
from native_cape_compatibility import inspect_saved_report

ARTIFACT_SHA = '895dae408c1eb67700248996a853b06b09e5c3015f2df30a7ea969cd90d76ae4'
ORDER = ['file_size', 'section_count', 'mean_section_entropy', 'max_section_entropy', 'root_created_child_within_30s']
NOTICE = 'Experimental model — limited training data and unverified labels.'
LIMITATIONS = [NOTICE,
    'Measurement transfer remains unvalidated: CAPE monitor-start/API-hook observations differ from native process-start/Sysmon observations.',
    'Only 17 selectively collected training samples with unverified publisher labels; model quality remains experimental.',
    'The score is an uncalibrated mean tree class score, not a reliable malware probability.',
    'This experimental prediction is excluded from the security verdict; validated ML remains unavailable.',
    'Section entropies are projected from native four-decimal values to CAPE two-decimal precision; boundary rounding can differ.']


def predict_experimental(payload, path, expected):
    try:
        extract(payload)  # Existing SHA/run, collection, attribution and cleanup checks.
        for key in ('static', 'dynamic'):
            if payload[key]['report'].get('evidence_binding') != {'sha256': payload['sha256'], 'run_id': payload['run_id']}:
                raise ValueError('evidence_binding')
        saved={'sample_id':None,'sha256':payload['sha256'],'stages':[
            {'stage':'static_analysis','status':'complete','report':payload['static']['report']},
            {'stage':'sandbox','status':'complete','report':payload['dynamic']['report']}]}
        projected=inspect_saved_report(saved)
        if not projected['native_window_complete'] or projected['pre_launch_collection_seconds'] < 0:
            return unavailable('INPUTS_INCOMPLETE','Experimental inference requires collection before launch and a complete measured 30-second post-launch window.')
        features=projected['native_features'];vector=[features[k] for k in ORDER]
        if any(type(x) not in (int,float) or not math.isfinite(x) for x in vector):
            raise ValueError('missing_or_nonfinite_features')
        # Reject ambiguous double-rounding rather than silently guess a measurement.
        for section in payload['static']['report']['sections']:
            value=section['entropy']
            if round(value-.00005,2) != round(value+.00005,2):
                return unavailable('INPUTS_INCOMPLETE','Section entropy precision is ambiguous for the experimental feature contract.')
    except InputError as error:
        return unavailable(error.code,str(error),missing=[error.code])
    except Exception:
        return unavailable('INPUTS_INCOMPLETE','Experimental feature identity or measurement checks failed; no values were imputed.')
    try:
        if expected != ARTIFACT_SHA or not path or not Path(path).is_file() or Path(path).stat().st_size > 128*1024**2:
            raise ValueError('experimental_artifact_not_pinned')
        raw=Path(path).read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:raise ValueError('artifact_hash')
        import joblib, sklearn, numpy as np
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import FunctionTransformer
        from sklearn.ensemble import RandomForestClassifier
        artifact=joblib.load(io.BytesIO(raw));model=artifact['model'];meta=artifact['metadata']
        if (meta.get('production_ready') is not False or meta.get('deployment_approved') is not False
                or meta.get('feature_order') != ORDER or meta.get('feature_schema') != 'cfd-cape-root-child-candidate-v1'
                or meta.get('model_version') != 'cape-experimental-4398-v1' or meta.get('threshold') != .5
                or meta.get('versions',{}).get('sklearn') != sklearn.__version__
                or type(model) is not Pipeline or list(model.named_steps) != ['finite_numeric_input','forest']
                or type(model.named_steps['finite_numeric_input']) is not FunctionTransformer
                or type(model.named_steps['forest']) is not RandomForestClassifier
                or model.n_features_in_ != 5 or list(model.classes_) != [0,1]):
            raise ValueError('experimental_contract_mismatch')
        score=float(model.predict_proba(np.asarray([vector],dtype=float))[0,1])
        if not math.isfinite(score) or not 0 <= score <= 1:raise ValueError('score')
    except Exception:
        return unavailable('MODEL_INVALID','The pinned experimental artifact or runtime is incompatible; no result was produced.')
    return {'status':'partial','mode':'experimental','inference_status':'complete',
        'display_label':'Experimental ML result','notice':NOTICE,
        'measurement_transfer':'unvalidated','model_quality':'experimental','validated_ml_status':'unavailable',
        'security_verdict_eligible':False,'verdict':None,'score':None,
        'schema_version':'cfd-static-dynamic-rf-v2','feature_schema':meta['feature_schema'],
        'model_version':meta['model_version'],'artifact_sha256':expected,
        'sha256':payload['sha256'],'run_id':payload['run_id'],
        'input_completeness':{'complete':True,'missing':[]},
        'feature_order':ORDER,'features':features,'feature_vector':vector,
        'experimental_result':{'prediction':int(score>=.5),'prediction_label':'publisher-malware' if score>=.5 else 'publisher-benign',
            'score':score,'threshold':.5,'score_meaning':'Uncalibrated mean tree score for unverified publisher label 1; not a reliable malware probability.'},
        'observation':{'behavior_window_seconds':30,'native_post_launch_seconds':projected['post_launch_window_seconds'],
            'root_guid':projected['root_guid'],'direct_children':projected['direct_children']},
        'reason':'Inference executed successfully. Measurement transfer is unvalidated; model quality is experimental. Validated ML remains unavailable.',
        'limitations':LIMITATIONS}
