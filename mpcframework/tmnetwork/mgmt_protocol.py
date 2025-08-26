import logging
import time

import msgpack
from twisted.internet import protocol, reactor, endpoints
from Crypto import Random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from .auth_protocol import AuthenticationProtocol
from ..storage import sqliteutils as sqt

logger = logging.getLogger('ManagementProtocol')
AUTH_PORT = 1251
MPCS_MPC_PORT = 1250


class ManagementProtocol(AuthenticationProtocol):

    def __init__(self, factory, **kwargs):
        self.factory = factory
        super().__init__(**kwargs)
        self.currentJobId = ''  # assumes the consumer client can request one job at a time

    def messageReceived(self, msg):
        global t1
        mtype = msg.pop('m-type', '')
        if mtype == 'runmpc':
            self.factory.job_count += 1  # TODO: Preliminary
            msg['job-id'] = self.currentJobId = 'J{:03}'.format(self.factory.job_count)
            t1 = time.time()
            print('START: {}'.format(t1))
            logger.info('new MPC job ({}) request from {}'.format(msg['job-id'], self.remotenode.name))
            requirements = msg.pop('required', {})
            self.factory.current_jobs[self.currentJobId] = {
                'requester': {
                    'name': self.remotenode.name,
                    'conn': self,
                },
                'requirements': requirements,
                'status': 'setting-up',
            }
            if 'fixp' in requirements:
                msg['fixp'] = requirements['fixp']
            self.inquiryDataSources(msg)
        elif mtype == 'reportdsize':
            self.collectDataSize(msg)
        elif mtype == 'requestack':
            self.collectMpcRequestAck(msg)
        elif mtype == 'ackmpc':
            self.processMpcAckResponse(msg)
        elif mtype == 'alive':
            self.updateLivenessState(msg)
        elif mtype == 'status':
            self.updateParticipantStatus(msg)
        return {}

    def inquiryDataSources(self, msg):
        current_job = self.factory.current_jobs[self.currentJobId]
        current_job['sources'] = jdatasources = list()
        source_clients = sqt.getRecordsFromTable(self.factory.rodb, 'clients', ['nodename'], ('input', 1))
        source_clients = [record['nodename'] for record in source_clients]
        # print(source_clients)
        msg['m-type'] = 'datarequest'
        for name, conn in self.factory.connections['clients'].items():
            if name in source_clients:
                logger.debug('requesting input data size from {}'.format(name))
                jdatasources.append(name)
                conn.sendData(msg)
        current_job['nsources'] = len(jdatasources)
        current_job['source_params'] = dict()

    def checkOnVerifiers(self, metadata):
        current_job = self.factory.current_jobs[metadata.get('job-id', '')]
        current_job['verifiers'] = verifiers = list()
        current_job['verifiers_ntwk'] = dict()
        for name, conn in self.factory.connections['verifiers'].items():
            logger.debug('sending alive-check message to \'{}\''.format(name))
            msg = {'m-type': 'hello'}
            msg.update(metadata)
            # verifiers.append(name)  # done upon response reception
            conn.sendData(msg)

    def checkOnMpcs(self, metadata):
        current_job = self.factory.current_jobs[metadata.get('job-id', '')]
        current_job['mpcs'] = mpcs = list()
        current_job['mpcs_ntwk'] = dict()
        for name, conn in self.factory.connections['mpcs'].items():
            logger.debug('requesting availability from {}'.format(name))
            msg = {'m-type': 'mpcrequest'}
            msg.update(metadata)
            mpcs.append(name)
            conn.sendData(msg)

    def collectDataSize(self, msg):
        logger.debug('received metadata from {}'.format(self.remotenode.name))
        jobId = msg.pop('job-id', '')
        if jobId:
            current_job = self.factory.current_jobs[jobId]
            if self.remotenode.name in current_job['sources']:
                current_job['source_params'][self.remotenode.name] = msg
                source_clt_replies = len(current_job['source_params'])
                if source_clt_replies == current_job['nsources']:
                    logger.info('all data sources\' responses received for job: {}'.format(jobId))
                    # print('All input client responses received:', current_job['source_params'])
                    self.checkOnVerifiers({'job-id': jobId})
                    # TODO: send the total number of inputs instead:
                    self.checkOnMpcs({'job-id': jobId, 'nsources': current_job['nsources']})
            else:
                logger.warning('received response from \'{}\' which is not a data source for job: {}'.
                                format(self.remotenode.name, jobId)
                )
        else:
            logger.warning('message from client \'{}\' with no job id'.format(self.remotenode.name))

    def collectMpcRequestAck(self, msg):
        logger.debug('received response to MPC request from {}'.format(self.remotenode.name))
        jobId = msg.pop('job-id', '')
        if jobId in self.factory.current_jobs:
            current_job = self.factory.current_jobs[jobId]
            if self.remotenode.name in current_job['mpcs']:
                available = msg.pop('available', False)
                if available:
                    current_job['mpcs_ntwk'][self.remotenode.name] = msg
                else:
                    current_job['mpcs'].remove(self.remotenode.name)
                mpcs_accepted = len(current_job['mpcs_ntwk'])
                if mpcs_accepted == len(current_job['mpcs']):
                    logger.info('all MPC servers\' responses received for job: {}'.format(jobId))
                    # print('All MPC server responses received:', current_job['mpcs_ntwk'])
                    any_client = current_job['sources'][0]
                    offeredsetup = {
                        'nservers': mpcs_accepted,
                        'locations': [],
                        'fixp': current_job['source_params'][any_client]['params']['fixp']
                    }
                    if not mpcs_accepted:
                        logger.warning('No MPC servers available to execute job: {}'.format(jobId))
                    self.sendMpcJobSetup(jobId, offeredsetup)
            else:
                logger.warning('received response from \'{}\' which was not required for job: {}'
                                .format(self.remotenode.name, jobId)
                )
        else:
            logger.warning('message from MPC server \'{}\' with no known job id'.format(self.remotenode.name))

    def sendMpcJobSetup(self, jobId, setup_info):
        requester = self.factory.current_jobs[jobId]['requester']
        requirements = self.factory.current_jobs[jobId]['requirements']
        offer = {
            'm-type': 'mpcsetup',
            'job-id': jobId,
            'setup': setup_info,
        }
        requester['conn'].sendData(offer)
        logger.info('sent offered MPC configuration to {} (job: {})'.format(requester['name'], jobId))

    def processMpcAckResponse(self, msg):
        logger.debug('received MPC configuration response from {}'.format(self.remotenode.name))
        jobId = msg.pop('job-id', '')
        if jobId:
            current_job = self.factory.current_jobs[jobId]
            if current_job['requester']['name'] != self.remotenode.name:
                logger.warning('{} is NOT the requester of MPC job: {}!!!'
                               .format(self.remotenode.name, jobId)
                )
                return
            if msg.get('execution', '') == 'proceed':
                logger.info('MPC job ({}) configuration accepted!'.format(jobId))
                current_job['pending_mpcs'] = list(current_job['mpcs'])
                current_job['pending_client'] = list(current_job['sources'])
                current_job['pending_verifier'] = []  # verifiers readiness not required to start execution
                # current_job['pending_verifier'] = list(current_job['verifiers'])
                # self._retrieveMpcsAuthInfo(jobId)  # deprecated
                self.distributeMpcPublicIds(jobId)

                self.distributeCredentials(jobId)
            else:
                logger.warning('MPC job ({}) execution not approved!'.format(jobId))
        else:
            logger.warning('message from MPC server \'{}\' with no job id'.format(self.remotenode.name))

    # def _retrieveMpcsAuthInfo(self, jobId):  # deprecated
    #     current_job = self.factory.current_jobs[jobId]
    #     current_job['mpcs_auth'] = mpcs_auth = dict()
    #     columns = ['sig_vk', 'symm_k', 'nonce', 'enc_pk']
    #     for _id, name in enumerate(current_job['mpcs']):
    #         mpcs_auth[name] = {
    #             'id': _id + 1,
    #             'ip-address': self.factory.connections['mpcs'][name].remotenode.ip,
    #         }
    #         filter = ('nodename', name)
    #         mpcs_record = sqt.getSingleRecordFromTable(self.factory.rodb, 'mpcs', columns, filter)
    #         for k, v in mpcs_record.items():
    #             mpcs_record[k] = bytes.fromhex(v)
    #         mpcs_auth[name].update(mpcs_record)

    def _retrieveServerAuthInfo(self, srvrtype, jobId):
        current_job = self.factory.current_jobs[jobId]
        key = srvrtype + '_auth'
        current_job[key] = srvr_auth = dict()
        columns = ['sig_vk', 'symm_k', 'nonce', 'enc_pk']
        for _id, name in enumerate(current_job[srvrtype]):
            srvr_auth[name] = {
                'id': _id + 1,
                'ip-address': self.factory.connections[srvrtype][name].remotenode.ip,
            }
            filter = ('nodename', name)
            srvr_record = sqt.getSingleRecordFromTable(self.factory.rodb, srvrtype, columns, filter)
            for k, v in srvr_record.items():
                srvr_record[k] = bytes.fromhex(v)
            srvr_auth[name].update(srvr_record)
        return srvr_auth

    def distributeMpcPublicIds(self, jobId):
        current_job = self.factory.current_jobs[jobId]
        leadmsg = {
            'm-type': 'identities',
            'job-id': jobId,
            'n-peers': len(current_job['mpcs']) - 1,
        }
        logger.info('distributing identities among {} MPC servers associated to job {}...'
                    .format(leadmsg['n-peers']+1, jobId)
        )
        # inform each MPC server about the number of peers whose identities they'll receive
        mpcs_auth = self._retrieveServerAuthInfo('mpcs', jobId)
        for srvrname, srecord in mpcs_auth.items():
            mpcs_conn = self.factory.connections['mpcs'][srvrname]
            leadmsg['id'] = srecord['id']
            mpcs_conn.sendData(leadmsg)
        # distribute the identities
        for srvrname, srecord in (current_job['mpcs_auth']).items():
            for destname in current_job['mpcs']:
                destconn = self.factory.connections['mpcs'][destname]
                if destname != srvrname:
                    mpcs_info = {
                        'id': srecord['id'],
                        'ip-address': srecord['ip-address'],
                        'port': current_job['mpcs_ntwk'][srvrname]['mpc-port'],
                        'vfk': srecord['sig_vk'],
                    }
                    destconn.sendData(mpcs_info)

    def distributeCredentials(self, jobId):
        current_job = self.factory.current_jobs[jobId]
        random_generator = Random.new().read
        leadmsg = {
            'm-type': 'credentials',
            'srvr-type': 'MPC',
            'job-id': jobId,
            'modulus': tuple(current_job['mpcs_ntwk'].values())[0]['modulus'],
            'n-mpcs': len(current_job['mpcs']),
        }
        logger.info('distributing credentials for {} MPC servers associated to job {}...'
                    .format(leadmsg['n-mpcs'], jobId)
        )
        srvrgroups = ['mpcs']
        if self._retrieveServerAuthInfo('verifiers', jobId):
            srvrgroups.append('verifiers')
        # distribution of MPCS and verification servers' credentials
        for srvrgroup in srvrgroups:
            srvr_auth = srvrgroup + '_auth'
            srvr_ntwk = srvrgroup + '_ntwk'
            if srvrgroup == 'verifiers':
                leadmsg.update({
                    'srvr-type': 'verification',
                    'n-verifiers': len(current_job['verifiers'])
                })
            for srvrname, srecord in (current_job[srvr_auth]).items():
                symm_k = srecord['symm_k']
                iv = srecord['nonce']
                server_nw_info = {
                    'job-id': jobId,  # TODO: Is this needed for every server record?
                    'server-id': srecord['id'],
                    'ip-address': srecord['ip-address'],
                    'port': current_job[srvr_ntwk][srvrname]['out-port'],
                }
                if srvr_auth == 'mpcs_auth':
                    vleadmsg = dict(leadmsg)
                    vleadmsg['clients'] = [current_job['requester']['name']]
                    for name, conn in self.factory.connections['verifiers'].items():
                        if name in current_job['verifiers']:
                            self._sendCredentialsToParticipant(
                                conn, vleadmsg, server_nw_info, random_generator, symm_k, iv
                            )
                            logger.debug('sent credentials for {} to {}'.format(srvrname, name))
                    server_nw_info['port'] = current_job['mpcs_ntwk'][srvrname]['in-port']
                    for name, conn in self.factory.connections['clients'].items():
                        if name in current_job['sources']:
                            self._sendCredentialsToParticipant(
                                conn, leadmsg, server_nw_info, random_generator, symm_k, iv
                            )
                            logger.debug('sent credentials for {} to {}'.format(srvrname, name))
                elif srvr_auth == 'verifiers_auth':
                    # for now it is assumed that the requester is the only node receiving the results
                    name = current_job['requester']['name']
                    conn = current_job['requester']['conn']
                    self._sendCredentialsToParticipant(
                        conn, leadmsg, server_nw_info, random_generator, symm_k, iv
                    )
                    logger.debug('sent credentials for {} to {}'.format(srvrname, name))

    def _sendCredentialsToParticipant(self, conn, leadmsg, srvr_info, generator, srvr_symm_k, srvr_nonce):
        if srvr_info['server-id'] == 1:  # the target node is alerted that credentials are coming
            conn.sendData(leadmsg)
        session_k = generator(32)
        session_iv = generator(16)
        session_details = {
            'ssk': session_k,
            'nonce': session_iv,
        }
        session_details.update(srvr_info)
        conn.sendData(session_details)
        ticket = {
            'nodename': conn.remotenode.name,
            'role': conn.remotenode.role,
            'ssk': session_k,
            'nonce': session_iv,
        }
        cipher = AES.new(srvr_symm_k, AES.MODE_CBC, srvr_nonce)
        ssticket = cipher.encrypt(pad(msgpack.dumps(ticket), AES.block_size))
        conn.sendData(ssticket, bypass=True)  # we do not want to double encrypt

    def updateParticipantStatus(self, msg):
        global t1
        remotename = self.remotenode.name
        logger.debug('received status message from {}'.format(remotename))
        jobId = msg.pop('job-id', '')
        if jobId:
            if msg.get('status', '') == 'setup-ready':
                current_job = self.factory.current_jobs[jobId]
                key = 'pending_' + self.remotenode.role.lower()  # TODO add the 's' as in clients/verifiers?
                if remotename in current_job[key]:  # fail-safe for verification servers which do not need to be online
                    current_job[key].remove(remotename)
                logger.info('{} \'{}\' is ready to start MPC job {}'
                            .format(self.remotenode.role, remotename, jobId)
                )
                if (self.remotenode.role != 'VERIFIER'
                        and not len(current_job['pending_client'])
                        and not len(current_job['pending_mpcs'])
                        and not len(current_job['pending_verifier'])):
                    t2 = time.time()
                    print('STOP: {:.3f} ms'.format((t2 - t1) * 1000))
                    if current_job['status'] == 'setting-up':
                        logger.info('participants READY! Comanding to start MPC job {}'.format(jobId))
                        self.startMpcJob(jobId)
                    else:
                        logger.warning('job {} is already in progress'.format(jobId))
            else:
                logger.warning('{} \'{}\' could not complete setup for MPC job {}'
                                .format(self.remotenode.role, remotename, jobId)
                )
        else:
            logger.warning('message from \'{}\' with no job id'.format(remotename))

    def startMpcJob(self, jobId):
        current_job = self.factory.current_jobs[jobId]
        msg = {
            'm-type': 'runmpc',
            'job-id': jobId,
            'clients': current_job['sources'],
            'metadata': current_job['source_params'],
            'verifiers': current_job['verifiers'],
        }
        for mpcserver in current_job['mpcs']:
            self.factory.connections['mpcs'][mpcserver].sendData(msg)
        current_job['status'] = 'in-progress'

    def updateLivenessState(self, metadata):
        logger.debug('received \'alive\' message from {}'.format(self.remotenode.name))
        jobId = metadata.pop('job-id', '')
        server_group = self.remotenode.role.lower()
        server_group += '' if server_group.endswith('s') else 's'
        if jobId in self.factory.current_jobs and server_group == 'verifiers':
            current_job = self.factory.current_jobs[jobId]
            current_job['verifiers'].append(self.remotenode.name)
            current_job['verifiers_ntwk'][self.remotenode.name] = metadata


class ManagementProtocolFactory(protocol.ServerFactory):

    def __init__(self, dbcon, node_list):
        self.node_list = node_list
        self.initializeNodesStatus()
        self.rodb = dbcon
        self.connections = {
            'clients': {},
            'mpcs': {},
            'verifiers': {},
        }
        self.job_count = 0
        self.current_jobs = {}

    def buildProtocol(self, addr):
        p = ManagementProtocol(self)
        return p

    def initializeNodesStatus(self):
        # TODO: revise how new registered nodes are included in this status
        client_names = self.node_list['clients']
        nclients = len(client_names)
        mpcs_names = self.node_list['mpcs']
        nmpcs = len(mpcs_names)
        verifier_names = self.node_list['verifiers']
        nverifiers = len(verifier_names)
        self.client_status = dict(zip(client_names, [{'online': False} for _ in range(nclients)]))
        self.mpcs_status = dict(zip(mpcs_names, [{'online': False} for _ in range(nmpcs)]))
        self.verifier_status = dict(
            zip(verifier_names, [{'online': False} for _ in range(nverifiers)])
        )


class ManagementServer:

    def __init__(self, dbcon, **kwargs):
        self.dbcon = dbcon
        self.kwargs = kwargs
        self.endpoint = None

    def start(self):
        self.endpoint = endpoints.TCP4ServerEndpoint(reactor, AUTH_PORT)
        factory = ManagementProtocolFactory(self.dbcon, **self.kwargs)
        self.endpoint.listen(factory)
        logger.info('management server started')
