import logging
import threading
import queue
import socket
from random import random
from time import sleep

from twisted.internet import protocol, endpoints, reactor, tcp
from twisted.internet.defer import inlineCallbacks, returnValue
from twisted.internet.error import CannotListenError

from mpcframework.network.outsourcing_protocol_base import OutsourcingProtocolBase
from mpcframework.utils.type_conversion import array2bytes

logger = logging.getLogger('VerifierOutsourcingServer')
ologger = logging.getLogger('VerifierOutputProtocol')


class VerifierOutputProtocol(OutsourcingProtocolBase):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.remoterole = 'CLIENT'

    def sendOutputs(self, preamble, data):
        self.sendData(preamble)
        self.sendData(array2bytes(data & (2**64 - 1), bintsize=8))
        ologger.debug('sent results to {}'.format(self.remotename))


class VerifierOutputProtocolFactory(protocol.ServerFactory):

    def __init__(self, srvr_identity):
        self.srvr_identity = srvr_identity
        self.connections = dict()
        self.pendingclients = set()

    def buildProtocol(self, addr):
        p = VerifierOutputProtocol(factory=self, srvr_identity=self.srvr_identity)
        return p

    def sendOutputs(self, preamble, results, recipients):
        count = len(results)
        preamble['count'] = count
        ologger.info('sending {} result elements...'.format(count))
        for recipient in recipients:
            if recipient in self.connections:
                self.connections[recipient].sendOutputs(preamble, results)
                self.pendingclients.add(recipient)


class VerifierOutsourcingServer(threading.Thread):

    def __init__(self, identity, startOutport):
        super().__init__(daemon=True)
        # self.setDaemon(True)
        self.identity = identity
        self.outport = startOutport
        self.portnumber = queue.Queue()
        self.ofactory = None

    def run(self):
        self.ofactory = outputFactory = VerifierOutputProtocolFactory(self.identity)
        bind_successful = False
        while not bind_successful:
            deferred = self.createEndpoint(outputFactory, self.outport)
            if isinstance(deferred.result, tcp.Port):
                bind_successful = True
            else:
                logger.debug('could not open port {}, trying with the next one'.format(self.outport))
                self.outport += 1
        logger.info('listening for clients on port {}...'.format(self.outport))
        self.portnumber.put({
            'out-port': self.outport,
        })
        reactor.run(installSignalHandlers=False)  # this prevent the error message

    def log_error(self, failure):
        failure.trap(CannotListenError)
        # logger.error('***** could not open port *****')

    @inlineCallbacks
    def createEndpoint(self, factory, port):
        endpoint = endpoints.TCP4ServerEndpoint(reactor, port)
        deferred = endpoint.listen(factory)
        deferred.addErrback(self.log_error)
        result = yield deferred
        returnValue(result)
