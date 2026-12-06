"""Strict client-side account directory contract; server authorization remains mandatory."""
from .core import identifier

def account_directory(rows):
    if type(rows) is not list or not 1<=len(rows)<=256:raise ValueError('invalid account directory')
    result={};admins=0
    for r in rows:
        if type(r) is not dict or set(r)!= {'username','role','tenant','active'}:raise ValueError('invalid account metadata')
        name=identifier(r['username']);role=r['role'];tenant=r['tenant'];active=r['active']
        if name in result or type(active) is not bool:raise ValueError('invalid account identity')
        if role=='admin':
            if tenant is not None or not active:raise ValueError('invalid administrator')
            admins+=1
        elif role in ('viewer','analyst'):identifier(tenant)
        else:raise ValueError('invalid role')
        result[name]=dict(username=name,role=role,tenant=tenant,active=active)
    if admins!=1:raise ValueError('administrator count')
    return result

def new_account(username,password,role,tenant,tenants):
    identifier(username);identifier(tenant)
    if tenant not in tenants or role not in ('viewer','analyst'):raise ValueError('invalid scope or role')
    if type(password) is not str or not 24<=len(password)<=128 or not password.isascii() or any(not 33<=ord(c)<=126 for c in password):raise ValueError('distinct explicit password, 24–128 printable ASCII characters required')
    return dict(username=username,password=password,role=role,tenant=tenant)
