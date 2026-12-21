"""Public logical model. protected_record is supplied by the live service."""
def evaluate(request, protected_record):
    flag=protected_record
    count=int(request.get('repeat',0))
    if not 0<=count<=2000: return {'error':'count out of range'}
    gate=count if request.get('store') is True else 0
    return {'result':flag if gate==1337 else 'denied'}
