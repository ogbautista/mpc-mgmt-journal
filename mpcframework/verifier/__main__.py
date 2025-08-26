#!/usr/bin/env python3
import os
import sys
import logging

from mpcframework.storage import sqlitedb as db
from mpcframework.network.verifier.verifier_registration_protocol import VerifierRegistrationProtocol
from mpcframework.network.verifier.verifier_control_protocol import VerifierControlProtocol

logging.basicConfig(format='%(asctime)s |%(levelname)-7s| %(name)s:%(message)s', level=logging.DEBUG)
logger = logging.getLogger('VerificationServerApplication')


logger.info('application started')
db.vrf_dir = os.path.split(sys.argv[0])[0]
_id = None
if len(sys.argv) > 1:
    try:
        _id = int(sys.argv[1])
    except ValueError:
        logger.error('invalid verifier id \'{}\''.format(sys.argv[1]))
        sys.exit(1)
    folder = format(_id, '03d')
else:
    folderlist = next(os.walk(db.vrf_dir))[1]
    folderlist.sort()
    if folderlist:
        folder = folderlist[0]
    else:
        folder = ''
identity = db.load_identity('VERIFIER', folder)

if identity:
    print('\xabverification server \'{}\'\xbb'.format(identity.get('nodename', '')))
else:
    if _id:
        resp = input('\xbb no information found for this verifier id. register new verifier? [yes]:')
        if resp.lower() not in ['', 'y', 'yes']:
            logger.info('application ended.')
            sys.exit(0)
    regp = VerifierRegistrationProtocol()
    identity = regp.execute()
    if not identity:
        logger.info('node registration NOT completed.')
        sys.exit(1)

ctrlchannel = VerifierControlProtocol(identity)
if not ctrlchannel.authenticate():
    sys.exit(1)

ctrlchannel.listenToServer()
ctrlchannel.close()
print('application closed.\n')
