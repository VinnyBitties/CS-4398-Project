import copy
import unittest
from llm_analyzer import provider_payload, validate_output, EXPERIMENTAL_LIMITATIONS


class ExperimentalReportingTests(unittest.TestCase):
    def test_prediction_and_score_cannot_influence_provider_payload(self):
        report={'analysis_complete':True,'ml_analysis':{'mode':'experimental','status':'partial','score':.999123,
            'verdict':'malicious','experimental_result':{'prediction':1,'score':.999123}}}
        first=provider_payload(report)
        report['ml_analysis'].update(score=.000123,verdict='benign',experimental_result={'prediction':0,'score':.000123})
        self.assertEqual(first,provider_payload(report))
        self.assertFalse(first['analysis_complete'])
        ml=next(x['observation'] for x in first['evidence'] if x['id']=='ml.unified')
        self.assertIsNone(ml['score']);self.assertIsNone(ml['verdict'])

    def test_saved_explanation_retains_fixed_experimental_limitations(self):
        payload=provider_payload({'experimental_ml':True})
        value={'summary':'Insufficient evidence.','risk':'low','findings':[],'techniques':[],
            'limitations':[],'progression_gaps':[],'attack_progression':[],'recommendations':[]}
        out=validate_output(value,payload)
        self.assertEqual(out['risk'],'unknown')
        self.assertTrue(all(x in out['limitations'] for x in EXPERIMENTAL_LIMITATIONS))

    def test_completed_windows_is_separate_from_experimental_ml(self):
        payload=provider_payload({'experimental_ml':True,'dynamic_analysis':{'collection':{'status':'complete'},'cleanup':{'status':'complete'}}})
        self.assertTrue(payload['windows_execution_complete']);self.assertFalse(payload['validated_ml_complete']);self.assertFalse(payload['analysis_complete'])
        value={'summary':'Missing Windows execution and ML.','risk':'unknown','findings':[],'techniques':[],
            'limitations':[],'progression_gaps':[],'attack_progression':[],'recommendations':[]}
        with self.assertRaisesRegex(ValueError,'contradicts'):validate_output(value,payload)
        value['summary']='Windows execution and collection completed. Validated ML remains unavailable.'
        self.assertIn('completed',validate_output(value,payload)['summary'])

    def test_missing_completion_metadata_is_not_success(self):
        payload=provider_payload({'dynamic_analysis':{'collection':None,'cleanup':None}})
        self.assertFalse(payload['windows_execution_complete'])

    def test_unconfirmed_background_is_not_a_technique_or_sample_claim(self):
        raw={'dynamic_analysis':{'summary':{'process_count':28,'registry_count':2666},
            'telemetry':{'processes':[{'image':r'C:\Windows\powershell.exe'}]},
            'collection':{'status':'complete'},'cleanup':{'status':'complete'}}}
        p=provider_payload(raw)
        self.assertEqual(p['allowed_techniques'],{})
        dynamic=next(x['observation']for x in p['evidence']if x['id']=='dynamic.summary')
        self.assertIsNone(dynamic['process_count'])
        value={'summary':'Sample generated a PowerShell process.','risk':'unknown','findings':[],
            'techniques':[],'limitations':[],'progression_gaps':[],'attack_progression':[], 'recommendations':[]}
        with self.assertRaisesRegex(ValueError,'attribution'):validate_output(value,p)
        value['summary']='Windows collection completed; no attributable behavior is available.'
        value['attack_progression']=[{'text':'Sample changed registry keys.','evidence_ids':['dynamic.summary']}]
        with self.assertRaisesRegex(ValueError,'confirmed'):validate_output(value,p)

    def test_confirmed_child_supports_only_evidence_linked_possible_technique(self):
        p=provider_payload({'dynamic_analysis':{'attribution':{'status':'complete','scope':'verified_sample_process_tree'},
            'summary':{'process_count':2},'telemetry':{'processes':[{'image':r'C:\powershell.exe'}]}}})
        self.assertEqual(p['allowed_techniques']['T1059.001'],['dynamic.powershell'])
        value={'summary':'A sample-tree PowerShell child was observed.','risk':'unknown','findings':[],
            'techniques':[{'id':'T1059.001','evidence_ids':['dynamic.powershell'],'confidence':'possible'}],
            'limitations':[],'progression_gaps':[],'attack_progression':[{'text':'Sample-tree child creation.','evidence_ids':['dynamic.powershell']}], 'recommendations':[]}
        self.assertEqual(validate_output(value,p)['risk'],'unknown')

if __name__=='__main__':unittest.main()
