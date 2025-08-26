import logging
import threading
import queue
import socket
# import json
from random import random
from time import sleep

from twisted.internet import protocol, endpoints, reactor, tcp
from twisted.internet.defer import inlineCallbacks, returnValue
from twisted.internet.error import CannotListenError

from mpcframework.network.outsourcing_protocol_base import OutsourcingProtocolBase
from mpcframework.utils.type_conversion import array2bytes, bytes2array

logger = logging.getLogger('MpcsOutsourcingServer')
ilogger = logging.getLogger('InputProtocol')
ologger = logging.getLogger('OutputProtocol')


class InputProtocol(OutsourcingProtocolBase):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def getinputs(self, masks):
        count = len(masks)
        ilogger.info('getting {} masked inputs from {}...'.format(count, self.remotename))
        self.sendData(count.to_bytes(3, 'little'))
        self.sendData(array2bytes(masks))

    def datareceived(self, bstring):
        array = bytes2array(bstring)
        self.factory.add2buffer(self.remotename, array)


class OutputProtocol(OutsourcingProtocolBase):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def sendOutputs(self, preamble, shares, macs):
        self.sendData(preamble)
        self.sendData(array2bytes(shares))
        self.sendData(array2bytes(macs))
        ologger.debug('sent outputs to {}'.format(self.remotename))

    def datareceived(self, data):
        self.factory.add2buffer(self.remotename, data)


class InputProtocolFactory(protocol.ServerFactory):

    def __init__(self, srvr_identity):
        self.srvr_identity = srvr_identity
        self.connections = dict()
        self.rxdata = dict()
        self.pendingclients = set()
        self.queue = queue.Queue()

    def buildProtocol(self, addr):
        p = InputProtocol(factory=self, srvr_identity=self.srvr_identity)
        return p

    def initiateInputProtocol(self, masks):
        self.pendingclients = set(masks.keys())  # the remote client's names
        for clientname, clientmasks in masks.items():
            self.connections[clientname].getinputs(clientmasks)
        return self.queue

    def add2buffer(self, clientname, data):
        if clientname in self.pendingclients:
            ilogger.debug('received {} elements from {}'.format(data.size, clientname))
            self.rxdata[clientname] = data
            self.pendingclients.remove(clientname)
            if not self.pendingclients:
                ilogger.info('received masked inputs from all clients')
                self.queue.put(self.rxdata.copy())
                self.rxdata.clear()


class OutputProtocolFactory(protocol.ServerFactory):

    def __init__(self, srvr_identity):
        self.srvr_identity = srvr_identity
        self.connections = dict()
        self.rxdata = dict()
        self.pendingclients = set()

    def buildProtocol(self, addr):
        p = OutputProtocol(factory=self, srvr_identity=self.srvr_identity)
        return p

    def sendOutputs(self, preamble, shares, macs, recipients):
        count = len(shares)
        preamble['count'] = count
        ologger.info('sending shares of {} result elements...'.format(count))
        for recipient in recipients:
            if recipient in self.connections:
                self.connections[recipient].sendOutputs(preamble, shares, macs)
                self.pendingclients.add(recipient)

    def add2buffer(self, clientname, data):
        if clientname in self.pendingclients:
            ologger.debug('received message from {}'.format(clientname))
            self.rxdata[clientname] = data
            self.pendingclients.remove(clientname)
            if not self.pendingclients:
                # TODO: future use
                self.rxdata.clear()


class MpcsOutsourcingServer(threading.Thread):

    def __init__(self, identity, startInport, startOutport):
        super().__init__(daemon=True)
        # self.setDaemon(True)
        self.identity = identity
        self.inport = startInport
        self.outport = startOutport
        self.portnumber = queue.Queue()
        self.ifacotry = None
        self.ofactory = None

    def run(self):
        self.ifactory = inputFactory = InputProtocolFactory(self.identity)
        bind_successful = False
        while not bind_successful:
            deferred = self.createEndpoint(inputFactory, self.inport)
            if isinstance(deferred.result, tcp.Port):
                bind_successful = True
            else:
                logger.debug('could not open port {}, trying with the next one'.format(self.inport))
                self.inport += 1
        logger.info('listening for source clients on port {}...'.format(self.inport))
        self.portnumber.put({
            'in-port': self.inport,
        })
        self.ofactory = outputFactory = OutputProtocolFactory(self.identity)
        bind_successful = False
        while not bind_successful:
            deferred = self.createEndpoint(outputFactory, self.outport)
            if isinstance(deferred.result, tcp.Port):
                bind_successful = True
            else:
                logger.debug('could not open port {}, trying with the next one'.format(self.outport))
                self.outport += 1
        logger.info('listening for verification servers on port {}...'.format(self.outport))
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
