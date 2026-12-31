import unittest

from adapters.eth_dvt_signer import merkle, signing_root


class SigningRoot(unittest.TestCase):
    def test_attestation_example_of_web3signer(self):
        chain = bytes.fromhex("04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673")
        block = bytes.fromhex("b2eedb01adbd02c828d5eec09b4c70cbba12ffffba525ebf48aca33028e8ad89")
        attestation = merkle(32, 0, block, merkle(0, bytes(32)), merkle(0, block))
        self.assertEqual(signing_root(attestation, 1, bytes([0, 0, 0, 1]), chain).hex(),
                         "548c9a015f4c96cb8b1ddbbdfca85846f85bf9f344a434c140f378cdfb5341f0")


if __name__ == "__main__":
    unittest.main()
