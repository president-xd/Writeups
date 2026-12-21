"""Public JSON client. Usage: python client.py ENDPOINT /path '{"key":"value"}'"""
import json,sys,urllib.request,urllib.error
endpoint,path=sys.argv[1:3]
request=urllib.request.Request(endpoint.rstrip('/')+path)
if len(sys.argv)>3:
    request.data=sys.argv[3].encode(); request.add_header('Content-Type','application/json')
try:
    with urllib.request.urlopen(request,timeout=10) as response: print(response.read().decode())
except urllib.error.HTTPError as error: print(error.read().decode())
