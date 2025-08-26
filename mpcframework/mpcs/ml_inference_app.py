"""
MPC Machine Learning Inference application (Online phase)

This MPC node runs an input protocol for clients to securely outsource their private data.
The resulting shares are sent to a Verification Server to reconstruct the results and verify their correctness.

External libraries used: numpy, twisted.
"""


import os
import sys
import logging
import math
import types
import numpy as np
from twisted.internet import reactor, threads

from mpcframework.spdz import dummy_resource_pool
from mpcframework.spdz.dummy_resource_pool import DummyResourcePool
from mpcframework.spdz.mpc_types import SecArray, sint
from mpcframework.network.mpcs.mpc_outsourcing_network import MpcsOutsourcingServer
from mpcframework.network.mpcs.mp_network import MpNetwork
from mpcframework.storage import dbio
from config import P, ALPHA

logger = logging.getLogger('MPCApplication')

"""
* * * * *  Initialization of some variables  * * * * *
"""
# Database containing raw materials for this party
mpcdir = os.path.split(sys.argv[0])[0]
dummy_resource_pool.ALPHA = ALPHA
dummy_resource_pool.FP_LENGTH = math.ceil(math.log2(P) / 8)


class MLInferenceApplication:

    def __init__(self, **kwargs):
        modulus = kwargs.get('modulus', 2)
        # fbits: number of fractional bits for the fixed point representation
        fbits = kwargs.get('fbits', 8)
        self.mpcparams = types.SimpleNamespace(p=modulus, fb=fbits, partyid=0)
        self._mpnet = None
        self._ioserver = None
        self._resourcepool = None
        # self.loadRawMaterials()  # moved to run() to avoid delay during the mpc setup
        # TODO: the modulus should be loaded from the raw materials db
        self.mpcparams.p = P
        # set classes' attributes
        SecArray._P = P
        sint._P = P

    @property
    def mpnetwork(self):
        return self._mpnet

    @mpnetwork.setter
    def mpnetwork(self, network):
        self._mpnet = network
        self.mpcparams.partyid = network.myId
        # set classes' attributes
        SecArray.myId = network.myId
        SecArray.network = network
        sint.myId = network.myId
        sint.network = network

    @property
    def ioserver(self):
        return self._ioserver

    @ioserver.setter
    def ioserver(self, server):
        self._ioserver = server

    @property
    def resourcepool(self):
        return self._resourcepool

    @resourcepool.setter
    def resourcepool(self, pool):
        self._resourcepool = pool
        # set classes' attributes
        SecArray.pool = pool
        sint.pool = pool

    def loadRawMaterials(self):
        # build the raw material db's full path
        partyid = self.mpcparams.partyid
        kwargs = {
            'myId': partyid,
            'nparties': self.mpnetwork.nparties,
            'P': P,
            'ALPHA': ALPHA,
        }
        self.resourcepool = DummyResourcePool(**kwargs)

    def loadMlModel(self):
        partyfolder = format(self.mpcparams.partyid, '03d')
        fulldbname = os.path.join(mpcdir, partyfolder, ml_model_db_name)
        return dbio.load_ml_model(fulldbname)

    def run(self, jobinfo):
        logger.info('running Secure MPC Application...')
        self.loadRawMaterials()

        # initiate input protocol
        fbits = None
        maskshares = dict()
        maskmacs = dict()
        shapes = dict()
        for client in jobinfo['clients']:
            if not fbits:
                fbits = jobinfo['metadata'][client]['params'].get('fixp', None)
            dshape = jobinfo['metadata'][client]['dsize']
            dsize = dshape[0] * dshape[1]
            shapes[client] = dshape
            randshares = []
            randmacs = []
            for _ in range(dsize):
                secRandom = self.resourcepool.getRandomSint()
                randshares.append(secRandom.share)
                randmacs.append(secRandom.mac)
            maskshares[client] = randshares
            maskmacs[client] = randmacs
        # replace the default fbits value by the required value
        if fbits:
            self.mpcparams.fb = fbits

        logger.info('sending mask shares to all clients')
        resqueue = threads.blockingCallFromThread(
            reactor, self.ioserver.ifactory.initiateInputProtocol, maskshares
        )
        allmaskedinputs = resqueue.get()
        logger.info('received masked inputs from all clients')

        # calculate the input shares and macs
        allinputshares = dict()
        allinputmacs = dict()
        alpha_i = self.resourcepool.alpha_i
        for client in maskshares.keys():
            randshares = np.array(maskshares[client])
            randmacs = np.array(maskmacs[client])
            maskedinputs = allmaskedinputs[client]
            if randshares.size == maskedinputs.size:
                if self.mpcparams.partyid == 1:
                    inputshares = np.mod(randshares + maskedinputs, self.mpcparams.p)
                else:
                    inputshares = randshares
                inputmacs = np.mod(randmacs + alpha_i * maskedinputs, self.mpcparams.p)
                allinputshares[client] = inputshares.reshape(shapes[client])
                allinputmacs[client] = inputmacs.reshape(shapes[client])
            else:
                logger.error('vector size mismatch - masks vs masked inputs')
                continue

        'THE SECURE INFERENCE IS PERFORMED IN AN MPC ENGINE (e.g., MP_SPDZ'
        'WE DO NOT WANT THE MPC PROTOCOL TIME ADDED TO THE INPUT + OUTPUT PROTOCOL, SO WE SKIP THAT CALL'
        'EACH INFERENCE FOR THE MNIST DATASET RETURNS a SINGLE NUMBER FOR EACH IMAGE'

        result_shares = list()
        result_macs = list()
        
        for client in jobinfo['clients']:
            result_shares.append(allinputshares[client][0, 0])
            result_macs.append(allinputmacs[client][0, 0])
        
        result_shares = np.array(result_shares).reshape(-1, 1)
        result_macs = np.array(result_macs).reshape(-1, 1)
        
        result_array = SecArray(result_shares, result_macs, f=self.mpcparams.fb)


        # report the results
        logger.info('sending out the results...')

        preamble = {
            'ks': alpha_i.to_bytes(16, 'big'),
            'shape': result_array.shape,
        }
        rshares = result_array.shares.flatten()
        rmacs = result_array.macs.flatten()

        reactor.callFromThread(
            self.ioserver.ofactory.sendOutputs, preamble, rshares, rmacs, jobinfo['verifiers']
        )

    def close(self):
        reactor.stop()
        self.mpnetwork.close()
