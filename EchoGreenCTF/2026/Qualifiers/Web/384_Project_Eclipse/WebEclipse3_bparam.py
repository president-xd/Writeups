from lib import *
import sys
s=sess()
P='/api/partners/atlas/preview'
t=req(s,'GET',P+'?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
extra='receipt receiptId receipt_id previewReceipt preview_receipt token receiptToken renderer render mode format view action download content export raw full approval approved approvalId workflow workflowId workflow_id reference ref transfer transferId batch batchId document documentId docId doc_id record record_id rec id target url callback partner partnerId sealed seal retention appendix include expand fields debug preview output type as kind access accessToken sig signature receipt_token rendererReceipt match matching'.split()
words=extra+[w.strip() for w in open('params.txt',encoding='latin1') if w.strip()]
words=[w for w in dict.fromkeys(words) if w!='recordId']
bases={'hpp':P+'?recordId=rec-104&recordId=rec-eclipse-772','104':P+'?recordId=rec-104'}
def norm(x): 
    import re; return re.sub(r'"receipt":"[^"]+"','',x)
for name,b in bases.items():
    base=norm(req(s,'GET',b).text)
    for i in range(0,len(words),60):
        ch=words[i:i+60]
        r=req(s,'GET',b,params=[(w,t) for w in ch])
        if norm(r.text)!=base: print(name,i,r.status_code,r.text[:200],ch,flush=True)
print('done')
