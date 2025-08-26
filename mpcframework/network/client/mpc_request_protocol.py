import logging
import types
import time
import numpy as np

from mpcframework.network.client.client_authentication_protocol import ClientAuthenticationProtocol
from mpcframework.network.client.client_outsourcing_network import ClientOutsourcingNetwork
from mpcframework.network.pmp_network import PmpNetwork
from mpcframework.utils.type_conversion import bytes2array

logger = logging.getLogger('MPCRequestProtocol')


class MPCRequestProtocol(ClientAuthenticationProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        modulus = kwargs.get('modulus', 2)
        # fbits: number of fractional bits for the fixed point representation
        fbits = kwargs.get('fbits', 10)
        self.jobs = dict()
        self.inwardNetwork = None
        self.outsourcingNetwork = None
        self.mpcparams = types.SimpleNamespace(p=modulus, fb=fbits)  # TODO: distinguish params among jobs
        self.scheduled = False

    def authenticate(self):
        return self.execute()

    def requestMpcJob(self, requirements):
        global t1
        global t2
        t1 = time.time()
        print('START: {}'.format(t1))
        # TODO: check requirements for validity
        self.mpcparams.fb = requirements.get('fixp', self.mpcparams.fb)
        msg = {
            'm-type': 'runmpc',
            'required': {
                'fixp': self.mpcparams.fb,
            }
        }
        if self.scheduled:
            return
        logger.debug("Requesting MPC job with requirements: %s", requirements)
        msg['required'].update(requirements)
        self.sendData(msg)
        response = self.receiveData()
        if response.pop('m-type', '') == 'mpcsetup':
            jobId = response.get('job-id', '')
            if not jobId:
                logger.warning('received MPC job configuration without a job id')
                return
            logger.info('received MPC job configuration from the management server (job: {})'
                        .format(jobId)
            )
            accepted = True
            if requirements.get('nservers', object()) > response['setup'].get('nservers', object()):
                # logger.debug('MPC servers: {}'.format(response['setup'].get('nservers', None)))
                accepted = False
            if requirements.get('fixp', self.mpcparams.fb) != response['setup'].get('fixp', 0):
                # logger.debug('fixp: {}'.format(response['setup'].get('fixp', None)))
                accepted = False
            msg = {
                'm-type': 'ackmpc',
                'job-id': jobId,
            }
            if accepted:
                logger.info('MPC service configuration accepted')
                msg['execution'] = 'proceed'
                self.jobs[jobId] = dict()
                self.scheduled = True
            else:
                logger.warning('MPC service offered does not meet the requirements\n')
                msg['execution'] = 'abort'
            self.sendData(msg)
            response = self.receiveData()
            if response.pop('m-type') == 'credentials':
                verifiers_info = self._getCredentials(response)
                if ((jobId == response.get('job-id', '')) and
                        len(verifiers_info) == self.jobs[jobId].get('n-verifiers', -1)):
                    self.inwardNetwork = PmpNetwork.setup(
                        self.nodeinfo['nodename'], verifiers_info, remotetype = 'verification'
                    )
                    t2 = time.time()
                    print('STOP 1: {:.3f} ms'.format((t2 - t1) * 1000))
                    self.retrieveResults(jobId)
        else:
            logger.warning('unkown message type from the management server\n')

    def listenToServer(self, clientapp):
        logger.info('listening to the management server...')
        while True:
            msg = self.receiveData()
            descriptor = msg.pop('m-type', '')
            if descriptor == 'datarequest':
                logger.info('received metadata request from the management server (job: {})'
                            .format(msg.get('job-id', ''))
                )
                if 'fixp' in msg and type(msg['fixp']) == int:
                    clientapp.param.fb = max(min(msg['fixp'], 32), 4)
                response = {
                    'm-type': 'reportdsize',  # or metadata?
                    'job-id': msg.get('job-id', ''),
                    'dsize': clientapp.dsize,
                    'params': {
                        'fixp': clientapp.param.fb,
                    }
                }
                self.sendData(response)
                logger.info('metadata sent')

            elif descriptor == 'credentials':
                jobId = msg.get('job-id', '')
                if not jobId:
                    continue
                clientapp.param.p = int.from_bytes(msg.get('modulus', b'\x02'), 'big')
                mpcs_info = self._getCredentials(msg)
                response = {
                    'm-type': 'status',
                    'job-id': jobId,
                }
                if jobId and len(mpcs_info) == self.jobs[jobId].get('n-mpcs', -1):
                    self.outsourcingNetwork = ClientOutsourcingNetwork.setup(
                        self.nodeinfo['nodename'], mpcs_info, modulus=clientapp.param.p
                    )
                    if self.outsourcingNetwork.fullyconnected:
                        response['status'] = 'setup-ready'
                        clientapp.outsnetwork = self.outsourcingNetwork
                    else:
                        response['status'] = 'setup-incomplete'
                else:
                    response['status'] = 'missing-data'
                self.sendData(response)
                # gives control to the main app to outsource their inputs
                return self.outsourcingNetwork.fullyconnected

            elif msg == {}:
                logger.info('stopped listening to the management server')
                break

    def _getCredentials(self, msg):
        jobId = msg.get('job-id', '')
        if not jobId:
            logger.warning('missing job id in \'credentials\' message')
            return {}
        try:
            current_job = self.jobs[jobId] = {
                'n-mpcs': msg['n-mpcs'],
            }
            srvrtype = msg['srvr-type']
            if srvrtype == 'verification':
                current_job['n-verifiers'] = ns = msg['n-verifiers']
                srvrgroup = 'verifiers'
            else:
                ns = current_job['n-mpcs']
                srvrgroup = 'mpcs'
        except KeyError as e:
            logger.error('while receiving mpcs credentials, missing parameter: {}'.format(e))
            return {}
        logger.info('receiving credentials for {} {} server(s) associated to job {}...'
                    .format(ns, srvrtype, jobId)
        )

        srvr_info = current_job[srvrgroup] = dict()
        for server in range(ns):
            server_conn_info = self.receiveData()
            if jobId != server_conn_info.pop('job-id'):
                self.receiveData(encdisable=True)  # receives and discards the session ticket
                continue
            srvrid = server_conn_info.get('server-id')
            srvr_info[srvrid] = server_conn_info
            ssticket = self.receiveData(encdisable=True)  # do not attempt to decrypt the ticket
            srvr_info[srvrid]['ssticket'] = ssticket
            srvraddr = ':'.join([server_conn_info['ip-address'], str(server_conn_info['port'])])
            logger.debug('received credentials to authenticate to {} server {} ({})'
                        .format(srvrtype, srvrid, srvraddr)
            )
        print('\xaball {} server\'s connection credentials have been received (job {})\xbb'
              .format(srvrtype, jobId)
        )
        return srvr_info

    # TODO: move this to the consumer client application
    def retrieveResults(self, jobId):
        global t1
        global t2
        current_job = self.jobs[jobId]
        srvrname = tuple(current_job['verifiers'].keys())[0]
        logger.info('waiting for results from {} server {}...'.format(self.inwardNetwork.remotetype, srvrname))
        # TODO: create a PmpNetwork class method to receive data from a specific remote server
        metadata = self.inwardNetwork.receivefromall()
        for _id, info in metadata.items():
            if info:
                shape = info['shape']
                logger.info('receiving result\'s array with size {}x{} from server {}'.format(shape[0], shape[1], _id))
            else:
                logger.warning('empty response from {} server {}'.format(self.inwardNetwork.remotetype, _id))
        results = self.inwardNetwork.receivefromall(binary=True)
        for _id, data in results.items():
            if data:
                output = bytes2array(data, bintsize=8).reshape(shape)
                output = output / 2 ** self.mpcparams.fb  # currently SecArray does not consider two operands with different fb
                t3 = time.time()
                print('\nSTOP 2.: {:.3f} ms'.format((t3 - t2) * 1000))
                print('STOP Tot.: {:.3f} ms\n'.format((t3 - t1) * 1000))
                print('\xab RESULT \xbb\n')
                print(output[:20])
                print('')
                logger.debug('Result: %s', output[:10])
            else:
                logger.warning('empty response from {} server {}'.format(self.inwardNetwork.remotetype, _id))
