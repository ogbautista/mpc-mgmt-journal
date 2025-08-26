#!/usr/bin/env python3
import os
import sys
import logging
import time
import types

from mpcframework.client.client_app import TurbineApp
from mpcframework.storage import sqlitedb as db
from mpcframework.network.client.client_registration_protocol import ClientRegistrationProtocol
from mpcframework.network.client.mpc_request_protocol import MPCRequestProtocol

logging.basicConfig(format='%(asctime)s |%(levelname)-7s| %(name)s:%(message)s', level=logging.DEBUG)
logger = logging.getLogger('ClientApplication')
autoconnect = True
ctrlchannel = None  # an instance of the management exchange protocol (for MPC job requests)
clientapp = None

mpc_params = {
    'nservers': 2,
    'location': 'any',
    'csp': 'any',  # cloud service provider
    'ncpus': 4,
    'ram': 8,
    'fixp': 14,
}

def exit_program():
    if ctrlchannel:
        ctrlchannel.close()
    print('application closed.\n')
    sys.exit(0)

def printClientName(identity):
    iotype = []
    if identity.get('datasource', False):
        iotype.append('source')
    if identity.get('dataconsumer', False):
        iotype.append('consumer')
    print('\xabdata {} client \'{}\'\xbb'.format('/'.join(iotype), identity.get('nodename', '')))


logger.info('application started')
prompt = '> '
authenticated = False
clientdir = os.path.split(sys.argv[0])[0]
db.clt_dir = clientdir
_id = None
if len(sys.argv) > 1:
    try:
        _id = int(sys.argv[1])
    except ValueError:
        logger.error('invalid client id \'{}\''.format(sys.argv[1]))
        sys.exit(1)
    folder = format(_id, '03d')
else:
    folderlist = next(os.walk(db.clt_dir))[1]
    folderlist.sort()
    if folderlist:
        folder = folderlist[0]
    else:
        folder = ''
identity = db.load_identity('CLIENT', folder)
if identity:
    printClientName(identity)
    prompt = '{}> '.format(identity['nodename'])
    if identity.get('datasource', False):
        basefolder = os.path.join(clientdir, folder)
        clientapp = TurbineApp(basefolder=basefolder)

# If this is an output client (data consumer)
inloop = True
token = None
while inloop:
    if identity and autoconnect and not authenticated:
        token = 'connect'
    else:
        # token = input(prompt).lower()
        # for automated tests with shadow
        if authenticated:
            # if token == 'runmpc' or token == '':
            time.sleep(1)
            # else:
            token = 'runmpc'
        else:
            # with autoconnect, got here because this node has no existing identity
            token = 'register'
    if token == 'register':
        if not identity:
            regp = ClientRegistrationProtocol()
            identity = regp.execute()
            prompt = '{}> '.format(identity.get('nodename', ''))
        else:
            print('\xabit appears that this client id is already registered\xbb')
    elif token == 'connect':
        if not identity:
            if _id:
                resp = input('\xbb no information found for this client id. register new client? [yes]:')
                if resp.lower() not in ['', 'y', 'yes']:
                    logger.info('application ended.')
                    sys.exit(0)
            regp = ClientRegistrationProtocol()
            identity = regp.execute()

        elif not authenticated:
            ctrlchannel = MPCRequestProtocol(identity)
            if identity.get('datasource', False):
                logger.info('source client on standby...')
                inloop = False
                # ctrlchannel.mpcparams.fb = clientapp.param.fb
            authenticated = ctrlchannel.authenticate()
            if not authenticated:
                sys.exit(1)
        else:
            print('\xabclient node connected already\xbb')

    elif token.startswith('runmpc'):
        if authenticated:
            ctrlchannel.requestMpcJob(mpc_params)
        else:
            print('\xabtype \'connect\' to authenticate to the management server first\xbb')

    elif token == 'exit':
        exit_program()

# if this is an input client (data source)
while True:
    if ctrlchannel.listenToServer(clientapp):
        clientapp.outsource_data()
    else:
        break
clientapp.close()
ctrlchannel.close()
print('application closed.\n')
