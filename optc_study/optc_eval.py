"""Frozen payload probes for upstream attribution, not event adjudication."""
import collections,hashlib,json,math,platform,time,traceback
from pathlib import Path
ROOT=Path('/content/optc_attribution');OUT=ROOT/'results'
MODELS={'bge':('BAAI/bge-small-en-v1.5','5c38ec7c405ec4b44b94cc5a9bb96e735b38267a','cls'),'secbert':('jackaduma/SecBERT','7c603df5bc4c5ba9c731bcc2ea0ab2db36e104cb','masked_mean'),'qwen3':('Qwen/Qwen3-Embedding-0.6B','97b0c614be4d77ee51c0cef4e5f07c00f9eb65b3','last_token')}
def sha(b):return hashlib.sha256(b).hexdigest()
def template(text):
    import re
    text=re.sub(r'(?i)\b[0-9a-f]{8}-[0-9a-f-]{27,}\b','<GUID>',text)
    text=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','<IP>',text)
    text=re.sub(r'[A-Za-z0-9+/=]{40,}','<BLOB>',text)
    return re.sub(r'\b\d+\b','<N>',text).casefold()
def prepare(rows,key_fn=lambda text:text):
    partitions=collections.defaultdict(set);labels=collections.defaultdict(set)
    for r in rows:partitions[key_fn(r['text'])].add(r['partition']);labels[key_fn(r['text'])].add(r['y'])
    report={'input':len(rows),'cross_class_payloads':sum(len(v)>1 for v in labels.values()),'cross_partition_excluded':0,'conflicting_label_excluded':0,'within_partition_duplicates_removed':0};kept=[];seen=set()
    for r in sorted(rows,key=lambda r:r['id']):
        if len(partitions[key_fn(r['text'])])>1:report['cross_partition_excluded']+=1;continue
        if len(labels[key_fn(r['text'])])>1:report['conflicting_label_excluded']+=1;continue
        k=(r['partition'],key_fn(r['text']))
        if k in seen:report['within_partition_duplicates_removed']+=1;continue
        seen.add(k);kept.append(r)
    report['retained']=len(kept)
    return kept,report

def metrics(y,scores,val_y,val_scores):
    import numpy as np
    from sklearn.metrics import roc_auc_score,average_precision_score
    neg=np.asarray(val_scores)[np.asarray(val_y)==0];k=math.floor(.01*len(neg))
    out={'roc_auc':float(roc_auc_score(y,scores)),'average_precision':float(average_precision_score(y,scores)),'test_prevalence':float(sum(y)/len(y)),'test_positive':int(sum(y)),'test_negative':int(len(y)-sum(y)),'validation_negatives':len(neg),'calibration_k':k,'operating_point':None}
    if k>=10:
        threshold=float(np.sort(neg)[len(neg)-k-1]);pred=np.asarray(scores)>threshold;truth=np.asarray(y)==1
        tp=int(sum(pred&truth));fp=int(sum(pred&~truth));fn=int(sum(~pred&truth));tn=int(sum(~pred&~truth))
        out['operating_point']={'nominal_validation_budget':.01,'threshold':threshold,'tp':tp,'fp':fp,'fn':fn,'tn':tn,'attribution_recall':tp/(tp+fn),'preattack_flag_rate':fp/(fp+tn)}
    return out

def main():
    import numpy as np,torch,importlib.metadata as md
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from transformers import AutoTokenizer,AutoModel
    from paper5_colab_dense import embed
    np.random.seed(42);torch.manual_seed(42);torch.cuda.manual_seed_all(42)
    if not torch.cuda.is_available():raise RuntimeError('Requested T4 unavailable')
    rows=[json.loads(s) for s in (ROOT/'records.jsonl').read_text().splitlines()]
    controls=[json.loads(s) for s in (ROOT/'controls.jsonl').read_text().splitlines()]
    audit=json.loads((OUT/'collection_audit.json').read_text());assert sha((ROOT/'records.jsonl').read_bytes())==audit['records_sha256']
    env={n:md.version(n) for n in ['torch','transformers','numpy','scikit-learn','huggingface-hub']};env.update(gpu=torch.cuda.get_device_name(0),python=platform.python_version())
    result={'status':'running','scope':'upstream_process_attribution_vs_preattack_not_adjudicated','unit_primary':'PROCESS/CREATE','access_mask_boundary':'unsupported','models':MODELS,'environment':env,'records_sha256':audit['records_sha256'],'script_sha256':sha(Path(__file__).read_bytes()),'units':{}}
    def save():
        tmp=OUT/'attribution_results.partial';tmp.write_text(json.dumps(result,indent=2,allow_nan=False));tmp.replace(OUT/'attribution_results.json')
    for unit in ['PROCESS/CREATE','SHELL/COMMAND']:
        data,filter_report=prepare([r for r in rows if r['unit']==unit]);name=unit.replace('/','_')
        u={'filter_report':filter_report,'partitions':{},'models':{}};result['units'][unit]=u
        indices={sc:[i for i,r in enumerate(data) if r['partition']==sc] for sc in ['sc1','sc2','sc3']}
        for sc,idx in indices.items():
            subset=[data[i] for i in idx];u['partitions'][sc]={'n':len(idx),'positive':sum(r['y'] for r in subset),'negative':sum(r['y']==0 for r in subset),'hosts':sorted({r['host'] for r in subset})}
        sets=[set(v['hosts']) for v in u['partitions'].values()];assert not any(sets[i]&sets[j] for i in range(3) for j in range(i))
        # Export IDs, payload hashes and provenance pointers, never raw payloads.
        with (OUT/(name+'_membership.jsonl')).open('w') as f:
            for r in data:f.write(json.dumps({k:v for k,v in r.items() if k!='text'})+'\n')
        save()
        texts=[r['text'] for r in data];labels=[r['y'] for r in data]
        for model_name in ['tfidf','bge','secbert','qwen3']:
            start=time.monotonic();m={'folds':[]};u['models'][model_name]=m
            try:
                vectors=None;control_vectors=None;unit_controls=[r for r in controls if r['unit']==unit]
                if model_name!='tfidf':
                    mid,rev,kind=MODELS[model_name]
                    tok=AutoTokenizer.from_pretrained(mid,revision=rev,trust_remote_code=False,padding_side='left' if model_name=='qwen3' else 'right')
                    model=AutoModel.from_pretrained(mid,revision=rev,trust_remote_code=False,torch_dtype=torch.float32,attn_implementation='eager').to('cuda').eval()
                    vectors,ls=embed(texts,tok,model,kind,8,512,labels,['benign_background']*len(labels));m['length_stats']=ls;m['model_revision']=rev
                    if unit_controls:
                        control_vectors,control_lengths=embed([r['text'] for r in unit_controls],tok,model,kind,8,512)
                        m['control_length_stats']=control_lengths
                    np.savez_compressed(ROOT/f'{name}_{model_name}_vectors.npz',vectors=vectors,control_vectors=control_vectors if control_vectors is not None else np.empty((0,vectors.shape[1])))
                    lengths=[len(x) for x in tok(texts,truncation=False,add_special_tokens=True)['input_ids']]
                    m['truncation_by_partition_class']={sc+'|'+str(y):{'n':sum(r['partition']==sc and r['y']==y for r in data),'truncated':sum(n>512 for n,r in zip(lengths,data) if r['partition']==sc and r['y']==y)} for sc in indices for y in [0,1]}
                    del model;torch.cuda.empty_cache()
                for fold,test in enumerate(['sc1','sc2','sc3']):
                    val=['sc1','sc2','sc3'][(fold+1)%3];train=['sc1','sc2','sc3'][(fold+2)%3]
                    ids={s:indices[x] for s,x in [('train',train),('val',val),('test',test)]}
                    report={'test_campaign':test,'validation_campaign':val,'training_campaign':train}
                    if any(len({labels[i] for i in ix})<2 for ix in ids.values()):
                        report['status']='unavailable_missing_class_after_filtering';m['folds'].append(report);continue
                    if model_name=='tfidf':
                        tf=TfidfVectorizer(ngram_range=(1,2),max_features=4096)
                        matrices={'train':tf.fit_transform([texts[i] for i in ids['train']])}
                        for s in ['val','test']:matrices[s]=tf.transform([texts[i] for i in ids[s]])
                    else:matrices={s:vectors[ix] for s,ix in ids.items()}
                    clf=LogisticRegression(C=1.,max_iter=1000,class_weight='balanced',random_state=42)
                    clf.fit(matrices['train'],[labels[i] for i in ids['train']]);scores={s:clf.predict_proba(matrices[s])[:,1] for s in ['val','test']}
                    report.update(status='completed',metrics=metrics([labels[i] for i in ids['test']],scores['test'],[labels[i] for i in ids['val']],scores['val']),classifier_iterations=clf.n_iter_.tolist())
                    report['sensitivity_subset']={'definition':'exclude_conhost_and_conservative_migrated_PID_descendants','counts':{},'metrics':None}
                    subset=[j for j,i in enumerate(ids['test']) if not data[i].get('sensitivity_exclusion',False)]
                    sy=[labels[ids['test'][j]] for j in subset]
                    report['sensitivity_subset']['counts']={'positive':sum(sy),'negative':len(sy)-sum(sy)}
                    if len(set(sy))==2:report['sensitivity_subset']['metrics']=metrics(sy,scores['test'][subset],[labels[i] for i in ids['val']],scores['val'])
                    with (OUT/f'{name}_{model_name}_{test}_scores.jsonl').open('w') as f:
                        for split in ['val','test']:
                            for i,score in zip(ids[split],scores[split]):f.write(json.dumps({'id':data[i]['id'],'host':data[i]['host'],'label':labels[i],'split':split,'score':float(score)})+'\n')
                    report['control_pools']={}
                    op=report['metrics']['operating_point']
                    for pool in ['same_host_preattack','attack_day_not_attributed']:
                        ci=[i for i,r in enumerate(unit_controls) if r['partition']==test and r['pool']==pool]
                        cr={'n':len(ci),'flagged':None,'status':'threshold_unavailable' if op is None else 'available'}
                        if ci:
                            cx=tf.transform([unit_controls[i]['text'] for i in ci]) if model_name=='tfidf' else control_vectors[ci]
                            cs=clf.predict_proba(cx)[:,1]
                            if op:cr['flagged']=int(sum(cs>op['threshold']))
                            with (OUT/f'{name}_{model_name}_{test}_{pool}_scores.jsonl').open('w') as f:
                                for i,score in zip(ci,cs):f.write(json.dumps({'id':unit_controls[i]['id'],'host':unit_controls[i]['host'],'pool':pool,'score':float(score)})+'\n')
                        report['control_pools'][pool]=cr
                    m['folds'].append(report);save()
                m['status']='completed';m['elapsed_seconds']=time.monotonic()-start
            except Exception:
                m['status']='failed';m['error']=traceback.format_exc();print(m['error'],flush=True)
            save();print('FINISHED',unit,model_name,m['status'],flush=True)
    result['status']='completed' if all(m['status']=='completed' for u in result['units'].values() for m in u['models'].values()) else 'partial_failed'
    save()
if __name__=='__main__':main()
