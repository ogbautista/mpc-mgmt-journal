import logging
import time
import types
import numpy as np
from twisted.internet import reactor

from .verifier_authentication_protocol import VerifierAuthenticationProtocol
from .verifier_outsourcing_network import VerifierOutsourcingServer
from .verifier_collecting_network import VerifierCollectingNetwork

logger = logging.getLogger("VerifierControlProtocol")
BASE_OUT_PORT = 1251


class VerifierControlProtocol(VerifierAuthenticationProtocol):

    def __init__(self, *args):
        super().__init__(*args)
        self.identity = args[0]
        self.jobs = dict()
        self.outserver = None
        self.outsourcingNetwork = None

    def authenticate(self):
        return self.execute()

    # TODO: determine whether some similarities with the MPCRequestProtocol than can be moved to another class
    # and create an Verification server application to move some code out of this network class
    def listenToServer(self):
        logger.info('listening to the management server...')
        while True:
            msg = self.receiveData()
            descriptor = msg.pop('m-type', '')
            if descriptor == 'hello':
                logger.debug('alive check')
                response = {'m-type': 'alive'}
                if 'job-id' in msg:
                    response['job-id'] = msg['job-id']
                    self.outserver = VerifierOutsourcingServer(self.identity, BASE_OUT_PORT)
                    self.outserver.start()
                    response.update(self.outserver.portnumber.get())
                    self.sendData(response)

            elif descriptor == 'credentials':
                jobId = msg.get('job-id', '')
                if not jobId:
                    continue
                current_job = self.jobs[jobId] = {
                    'n-mpcs': msg.get('n-mpcs', 0),
                    'mpcs': {},
                    'clients': msg.get('clients', []),
                    'modulus': int.from_bytes(msg.get('modulus', b'\x02'), 'big'),
                }
                mpcs_info = self._getCredentials(msg)

                self.outsourcingNetwork = VerifierCollectingNetwork.setup(
                    self.nodeinfo['nodename'], mpcs_info, modulus=current_job['modulus'],
                )
                response = {
                    'm-type': 'status',
                    'job-id': jobId,
                }
                if self.outsourcingNetwork.fullyconnected:
                    response['status'] = 'setup-ready'
                else:
                    response['status'] = 'setup-incomplete'
                self.sendData(response)
                if self.outsourcingNetwork.fullyconnected:
                    logger.info('waiting for results from the {} servers...'
                                .format(self.outsourcingNetwork.remotetype))
                    # perform the verification and report the results
                    results = self.outsourcingNetwork.receiveOutputs()
                    alpha = results['alpha']
                    modulus = results['modulus']
                    output = results['results']
                    macs = results['macs']
                    macscal = np.mod(alpha * output, modulus)
                    correctcount = (macs == macscal).sum()
                    print('\n\xabCORRECTNESS VERIFICATION RESULT\xbb')
                    print('MAC check passed on {} out of {} elements\n'.format(correctcount, output.size))
                    logger.info('MAC check passed on %d out of %d elements', correctcount, output.size)

                    # Send the results to the consumer client
                    preamble = {
                        'job-id': jobId,
                        'shape': results.get('shape', (None,)),
                    }
                    reactor.callFromThread(
                        self.outserver.ofactory.sendOutputs, preamble, output, current_job['clients']
                    )
                    time.sleep(2)
                else:
                    logger.warning('could not connect to all MPC servers')

            elif msg == {}:
                logger.info('stopped listening to the management server')
                break

    def _getCredentials(self, msg):
        jobId = msg['job-id']
        current_job = self.jobs[jobId]
        logger.info('receiving credentials for {} MPC servers associated to job {}...'
                    .format(current_job['n-mpcs'], jobId)
        )
        srvr_info = current_job['mpcs']
        for server in range(current_job['n-mpcs']):
            server_conn_info = self.receiveData()
            if jobId != server_conn_info.pop('job-id'):
                _ = self.receiveData(encdisable=True)  # receives and discards the session ticket
                continue
            srvrid = server_conn_info.get('server-id')
            srvr_info[srvrid] = server_conn_info
            ssticket = self.receiveData(encdisable=True)  # do not attempt to decrypt the ticket
            srvr_info[srvrid]['ssticket'] = ssticket
            srvraddr = ':'.join([server_conn_info['ip-address'], str(server_conn_info['port'])])
            logger.debug('received credentials to authenticate to MPC server {} ({})'
                        .format(srvrid, srvraddr)
            )
        print('\xaball MPC server\'s connection credentials have been received (job {})\xbb'
              .format(jobId)
        )
        return srvr_info
