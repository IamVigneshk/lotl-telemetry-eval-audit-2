"""Pure sampling/representation helpers for an attribution-only study."""
import hashlib,heapq

def host(value):return value.casefold().split('.')[0]
def payload(e):
    p=e.get('properties',{})
    keys=('command_line','image_path','parent_image_path') if (e['object'],e['action'])==('PROCESS','CREATE') else ('payload','image_path')
    return '\n'.join(str(p.get(k,'')) for k in keys)
def host_partition(value,mapping):
    h=host(value)
    return mapping.get(h,'sc'+str(1+int(hashlib.sha256(h.encode()).hexdigest(),16)%3))
class PrioritySample:
    def __init__(self,n):self.n=n;self.heap=[]
    def add(self,key,row):
        item=(-int(hashlib.sha256(('42:'+key).encode()).hexdigest(),16),key,row)
        if len(self.heap)<self.n:heapq.heappush(self.heap,item)
        elif item[:2]>self.heap[0][:2]:heapq.heapreplace(self.heap,item)
    def rows(self):return [x[2] for x in sorted(self.heap,key=lambda x:x[:2],reverse=True)]
