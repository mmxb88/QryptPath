"""Transport-independent local service operation allowlist and dispatch."""
import base64

MAX_FRAME=8*1024*1024
OPERATIONS={
    'login':('username','password'),
    'logout':('token',),
    'clients':('token',),
    'history':('token','tenant'),
    'read':('token','tenant','revision'),
    'compare':('token','tenant','before','after'),
    'save':('token','tenant','raw_b64','fmt','horizon','expected_revision'),
    'list_users':('token',),
    'add_user':('token','username','password','role','tenant'),
    'revoke_user':('token','username'),
}


def dispatch(broker,request):
    if type(request) is not dict or set(request)!= {'operation','args'}:
        raise ValueError('invalid request')
    op=request['operation']
    args=request['args']
    if type(op) is not str or op not in OPERATIONS or type(args) is not dict or set(args)!=set(OPERATIONS[op]):
        raise ValueError('invalid operation')
    if op=='save':
        encoded=args['raw_b64']
        if type(encoded) is not str or len(encoded)>5_333_336:
            raise ValueError('invalid inventory')
        raw=base64.b64decode(encoded,validate=True)
        return broker.save(args['token'],args['tenant'],raw,args['fmt'],args['horizon'],args['expected_revision'])
    # Exact allowlist, not arbitrary method dispatch.
    handlers={'login':broker.login,'logout':broker.logout,'clients':broker.clients,
              'history':broker.history,'read':broker.read,'compare':broker.compare,
              'list_users':lambda **kw:broker.list_users(**kw),'add_user':broker.add_user,'revoke_user':broker.revoke_user}
    return handlers[op](**args)

