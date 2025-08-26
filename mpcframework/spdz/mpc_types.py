import numpy as np
# from config import ALPHA  # This is to be removed when I move MAC check out of this file


class sint:

    pool = None
    network = None
    _P = 2
    myId = 0

    def __init__(self, share=0, mac=0):
        self._share = share % self._P
        self._mac = mac % self._P

    def __str__(self):
        return "SecretShare(share={}, mac={})".format(self.share, self.mac)

    @property
    def share(self):
        return self._share

    @share.setter
    def share(self, share):
        self._share = share % self._P

    @property
    def mac(self):
        return self._mac

    @mac.setter
    def mac(self, mac):
        self._mac = mac % self._P


class SecArray():

    pool = None
    network = None
    _P = 2
    myId = 0

    def __new__(cls, shares=[], macs=[], f=0, k=32):
        # Our secret shares are composed of a share value and a mac
        # They are stored in different arrays to be able to operate on them quicker
        # TODO: should it be specified dtype as integer?. (test for P of 64 bits or less)'
        shares_arr = np.array(shares, object)
        macs_arr = np.array(macs, object)
        'Revise for: maybe `shape` can be calculated everytime it is requested'
        shape = shares_arr.shape
        if shape == macs_arr.shape:
            newSarray = object.__new__(cls)
            newSarray._shares = shares_arr
            newSarray._macs = macs_arr
            newSarray._shape = shape
            return newSarray
        else:
            raise ValueError ('shares and macs objects must have the same dimensions')

    def __init__(self, shares=[], macs=[], f=0, k=32):
        # The number of bits for the fractional parts if given by f.
        # f = 0 is equivalent to a share of a secure 'integer'
        self._f = f
        # The total number of bits that represent a value in clear form
        self._k = k
        # The number of dimensions of the secure array
        self._ndim = self._shares.ndim
        # The number of elements in the secure array
        self._size = self._shares.size
        # The size of the finite field

    @property
    def shares(self):
        return self._shares

    @property
    def macs(self):
        return self._macs

    @property
    def f(self):
        return self._f

    @property
    def k(self):
        return self._k

    @property
    def ndim(self):
        return self._ndim

    @property
    def shape(self):
        return self._shape

    @property
    def size(self):
        return self._size

    def __getitem__(self, index):
        if isinstance(index, (int, slice, tuple)):
            shares = self._shares[index]
            macs = self._macs[index]
            return self.__class__(shares, macs, self._f, self._k)
        else:
            print('{}: {} not supported.'.format(index, type(index)))

    def reshape(self, newshape):
        shares = self._shares.reshape(newshape)
        macs = self._macs.reshape(newshape)
        return SecArray(shares, macs, f=self._f, k=self._k)

    def flatten(self):
        shares = self._shares.flatten()
        macs = self._macs.flatten()
        return SecArray(shares, macs, f=self._f, k=self._k)

