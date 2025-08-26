import random
import numpy as np

from .mpc_types import SecArray, sint


class DummyResourcePool:
    """
    A dummy resource pool.

    Generate pseudo-random raw materials required on-demand by the online phase.
    It is used when there is no availability of a store of raw materials and the
    only interest is to bechmark the online phase.
    Note however that some special structures like ramdom matrix triples may
    take a relative long time to be generated, and this may impact performance
    compared to reading it from a locally available store.

    Requires that `numpy` be installed within the Python environment.

    Properties
    ----------
    ALPHA_i : int
        __ALPHA_i, this party's share of the global ALPHA
    """

    def __init__(self, myId, nparties, P, ALPHA):
        """
        The initializer.

        Initializes the seed for the pseudo-random generator and the number of
        parties in the MPC set. Pseudo randomly generates a key share (ALPHA_i)
        which is different for each party.

        Parameters
        ----------
        nparties : int
            The number of parties in the MPC set
        """

        self._rgen=random.Random()
        self._rgen.seed(3471)
        self.__nparties = nparties
        self._P = P
        self._pId = myId
        self.__ALPHA_i = self.__getShare_i(ALPHA)

    @property
    def alpha_i(self):
        return self.__ALPHA_i

    @property
    def p(self):
        return self._P

    @property
    def partyId(self):
        return self._pId

    def getTriple(self):
        """
        Generates an authenticated Beaver triple of elements within Z_p.

        Generates 3 field elements (A, B, C) such that C = A * B and their
        authenticating MACs.
        The field elements and MACs are secret shared thereafter.
        Elements A and B are uniformly sampled from a finite field Z_p.

        Returns
        -------
        list
            A list of 3 `sint` objects which are this party's authenticated
            shares [a_i, b_i, c_i] and their corresponding MAC shares.
        """

        res = []
        A = self._rgen.randrange(self.p)
        B = self._rgen.randrange(self.p)
        res += [self.getSecretShare(A), self.getSecretShare(B)]
        C = (A * B) % self.p
        res.append(self.getSecretShare(C))
        return res


    def getRandomSint(self):
        """
        Generates an authenticated share of a random element within Z_p.

        Returns
        -------
        sint
            A secure integer representing an authenticated share of a random
            field element in Z_p.
        """

        rFieldElement = self._rgen.randrange(self.p)
        return self.getSecretShare(rFieldElement)


    def __getShare_i(self, fieldElement):
        """
        Generates this party's secret-share of a fieldElement (Z_p).

        Parameters
        ----------
        fieldElement : int
            The field element to be secret-shared

        Returns
        -------
        share_i : int
            The share of the input field element that corresponds to this party.
        """

        # fieldElement = fieldElement % P
        # print('Element to secret-share:', fieldElement)
        share_i = None
        if self.__nparties > 1:
            sum = 0
            for i in range(1, self.__nparties):
                value = self._rgen.randrange(self.p)
                sum += value
                if self.partyId == i:
                    share_i = value
            if share_i is None: # meaning that this is the last PARTY
                share_i = (fieldElement - sum) % self.p
        else:
            share_i = fieldElement
        return share_i


    def __getMatrixShare_i(self, fieldEarray):
        """
        Matrix version of the __getShare_i method.

        Parameters
        ----------
        fieldEarray : numpy.ndarray
            The 2D-array of field elements to be secret-shared

        Returns
        -------
        mShare_i : numpy.ndarray
            The 2D-array share that corresponds to this party.
        """

        mShare_i = None
        if self.__nparties > 1:
            rows, cols = fieldEarray.shape
            size = rows*cols
            accum = np.zeros(size, int)
            for i in range(1, self.__nparties):
                elements = np.array([self._rgen.randrange(self.p) for _ in range(size)])
                accum = accum + elements
                if self.partyId == i:
                    mShare_i = elements
            if mShare_i is None: # meaning that this is the last PARTY
                mShare_i = np.mod(fieldEarray.flatten()-accum, self.p)
            mShare_i = mShare_i.reshape(rows, cols)
        else:
            mShare_i = fieldEarray.copy()
        return mShare_i

    # This is temporary while Input Protocol is implemented
    def getSecretShare(self, value):
        """
        Generates this party's authenticated secret share of an element in Z_p.

        Generates the authenticated secret-share (value and MAC) for this PARTY
        from the given input value. The input is an element of Z_p.

        Parameters
        ----------
        value : int
            The private field element of Z_p to be secret-shared

        Returns
        -------
        sint
            A secure integer (sint) object which contains the authenticated
            secret-share of the private input value for this party.
        """

        res = sint()
        res.share = self.__getShare_i(value)
        res.mac = self.__getShare_i(ALPHA*value) % self.p
        return res


    def getMatrixSecretShare(self, in_array, fbits=0):
        """
        Matrix version of the getSecretShare method.

        Parameters
        ----------
        in_array : numpy.ndarray
            The private 2D-matrix to be secret shared. Elements of the metrix
            are considered to be contained in Z_p.

        fbits : int
            Number of fractional bits used on each integer element representing
            fixed point values.

        Returns
        -------
        SecArray
            A secure array representing the autehnticated secret share of the
            input matrix for this PARTY.
        """

        value_shares = self.__getMatrixShare_i(in_array)
        mac_shares = self.__getMatrixShare_i(np.mod(ALPHA*in_array, self.p))
        return SecArray(value_shares, mac_shares, f=fbits)


    def getRandomBit(self):
        return self.getSecretShare(round(self._rgen.random()))


    def getRandom2l_m(self, m):
        l = FP_LENGTH - 2
        return self.__getShare_i(2**(l-m))


    def getMatrixTriple(self, m, n, p):
        """
        Generates a matrix triple with elements from a finite field of size P.

        Generates three matrices (A, B, C) such that C = A x B, as well as their
        authenticating MAC matrices.
        The matrices and MACs are secret-shared thereafter.
        The elements of matrices A and B are uniformly sampled from a finite
        field Z_p.

        Parameters
        ----------
        m : int
            Number of rows of matrix A
        n : int
            Size of the common dimension
        p : int, optional
            Number of columns of matrix B (default is None)
            if no value is given, it is assigned the value of m.

        Returns
        -------
        tuple
            A tuple with three SecArray objects (A_i, B_i, C_i)
        """

        if p is None:
            p = m

        A_list = [self._rgen.randrange(self.p) for _ in range (m*n)]
        B_list = [self._rgen.randrange(self.p) for _ in range (n*p)]
        A = np.array(A_list).reshape(m, n)
        B = np.array(B_list).reshape(n, p)
        C = np.matmul(A, B)
        C = np.mod(C, self.p)

        sA = self.getMatrixSecretShare(A)
        sB = self.getMatrixSecretShare(B)
        sC = self.getMatrixSecretShare(C)

        return sA, sB, sC


    def setNParties(self, nparties):
        self.__nparties = nparties
        self.__ALPHA_i = self.__getShare_i(ALPHA)
