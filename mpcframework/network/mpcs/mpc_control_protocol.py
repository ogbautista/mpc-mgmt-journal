import logging

from mpcframework.network.mpcs.mpcs_authentication_protocol import MPCSAuthenticationProtocol
from mpcframework.network.mpcs.mpc_outsourcing_network import MpcsOutsourcingServer
from mpcframework.network.mpcs.mp_network import MpNetwork

logger = logging.getLogger('MPCControlProtocol')
BASE_IN_PORT = 1270  # used for input (source) clients' connections
BASE_OUT_PORT = 1260  # used for verifiers' connections


class MPCControlProtocol(MPCSAuthenticationProtocol):

    def __init__(self, *args):
        super().__init__(*args)
        self.identity = args[0]
        self.currentJobId = ''
        self.mpcnet = None
        self.ioserver = None
        self.resourcepool = None
        self.mpc_ntwk_set = dict()

    def authenticate(self):
        return self.execute()

    def listenToServer(self, mpcapp):
        logger.info('listening to the management server...')
        while True:
            msg =  self.receiveData()
            descriptor = msg.pop('m-type', '')

            if descriptor == 'hello':
                logger.debug('alive check')
                response = {'m-type': 'alive'}

            elif descriptor == 'mpcrequest':
                jobId = msg.pop('job-id', '')
                logger.info('MPC request ({})'.format(jobId))
                response = {
                    'm-type': 'requestack',
                    'job-id': jobId
                }
                if self.currentJobId:  # already reserved to perform an MPC job
                    response.update({
                        'available': False,
                    })
                else:
                    self.currentJobId = jobId
                    self.mpcnet = MpNetwork(self.identity['sig_sk'])
                    self.ioserver = MpcsOutsourcingServer(self.identity, BASE_IN_PORT, BASE_OUT_PORT)
                    self.ioserver.start()
                    response.update({
                        'available': True,
                        'mpc-port': self.mpcnet.port,
                        'modulus': mpcapp.mpcparams.p.to_bytes(16, 'big'),
                    })
                    for _ in range(2):
                        response.update(self.ioserver.portnumber.get())
                mpcapp.ioserver = self.ioserver
                logger.info('MPC request acknowledged')

            elif descriptor == 'identities':
                jobId = msg.get('job-id', '')
                if jobId == self.currentJobId:
                    logger.info('receiving MPC server identities for job {}'.format(jobId))
                    try:
                        self.mpc_ntwk_set['myId'] = msg['id']
                        self.mpc_ntwk_set['npeers'] = npeers = msg['n-peers']
                    except KeyError as e:
                        logger.error('missing parameter: {}'.format(e))
                else:
                    logger.warning('missing job id in \'identities\' message')
                    continue
                peers = self.mpc_ntwk_set['peers'] = {}
                for _ in range(npeers):
                    peer_info = self.receiveData()
                    try:
                        _id = peer_info.pop('id')
                        peers[_id] = peer_info
                    except KeyError as e:
                        logger.error('missing key: {}'.format(e))
                print('\xaball MPC peer\'s identities have been received\xbb')
                response = {
                    'm-type': 'status',
                    'job-id': jobId,
                }
                if self.mpcnet.setup(**self.mpc_ntwk_set):
                    response['status'] = 'setup-ready'
                    mpcapp.mpnetwork = self.mpcnet
                else:
                    response['status'] = 'setup-incomplete'

            elif descriptor == 'runmpc':
                logger.info('initiating execution of job {}...'.format(jobId))
                jobinfo = {
                    'job-id': msg.get('job-id', ''),
                    'clients': msg.get('clients', []),
                    'metadata': msg.get('metadata', {}),
                    'verifiers': msg.get('verifiers', []),
                }
                return jobinfo

            elif msg == {}:
                logger.info('stopped listening to the management server')
                break

            if response:
                self.sendData(response)
