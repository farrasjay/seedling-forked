import unittest
from django.test import TestCase, Client
from django.urls import reverse
from django.contrib.auth import get_user_model

from seedling.models import CustomUser, CropType, Crop, Transaction, EWalletTopUp

User = get_user_model()

class TestCustomUserModel(TestCase):
    def setUp(self):
        self.buyer = User.objects.create_user(
            username='buyer',
            password='password',
            role='user')
        self.farmer = User.objects.create_user(
            username='farmer',
            password='password',
            role='admin')

    def test_buyer_not_recognized_as_admin(self):
        self.assertFalse(self.buyer.is_admin())

    def test_farmer_not_recognized_as_general_user(self):
        self.assertFalse(self.farmer.is_user())


class TestCropTypeModel(TestCase):
    def setUp(self):
        self.farmer = User.objects.create_user(
            username='farmer',
            password='password',
            role='admin')
        self.crop_type = CropType.objects.create(
            name='wheat'
        )

    def test_crop_type_creation(self):
        self.assertEqual(str(self.crop_type), f"{self.crop_type.name}")

    # def test_total_stock(self):
    #     crop1 = Crop.objects.create(crop_type=self.crop_type, price_per_unit=10.00, stock=50, farmer=self.farmer)
    #     crop2 = Crop.objects.create(crop_type=self.crop_type, price_per_unit=15.00, stock=30, farmer=self.farmer)
    #     self.assertEqual(self.crop_type.total_stock, 80)

    # def test_lowest_price(self):
    #     crop1 = Crop.objects.create(crop_type=self.crop_type, price_per_unit=10.00, stock=50, farmer=self.farmer)
    #     crop2 = Crop.objects.create(crop_type=self.crop_type, price_per_unit=15.00, stock=30, farmer=self.farmer)
    #     self.assertEqual(self.crop_type.lowest_price, 10.00)


class TestCropModel(TestCase):
    def setUp(self):
        self.farmer = User.objects.create_user(
            username='farmer',
            password='password',
            role='admin')
        self.crop_type = CropType.objects.create(name='Wheat')
        self.crop = Crop.objects.create(crop_type=self.crop_type, price_per_unit=10.00, stock=100, farmer=self.farmer)

    def test_crop_creation(self):
        self.assertEqual(self.crop.crop_type.name, 'Wheat')
        self.assertEqual(self.crop.price_per_unit, 10.00)
        self.assertEqual(self.crop.stock, 100)

    def test_crop(self):
        self.assertEqual(str(self.crop), f"{self.crop.crop_type.name} by {self.crop.farmer.username} (Stock: {self.crop.stock})")

class TestTransactionModel(TestCase):
    def setUp(self):
        self.buyer = User.objects.create_user(
            username='buyer',
            password='password',
            role='user')
        self.farmer = User.objects.create_user(
            username='farmer',
            password='password',
            role='admin')
        self.crop_type = CropType.objects.create(name='Wheat')
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=10.00,
            stock=100,
            farmer=self.farmer)
        self.transaction = Transaction.objects.create(
            buyer=self.buyer,
            crop=self.crop,
            quantity=10,
            total_price=100.00,
            status='pending',
            transaction_type='purchase')

    def test_transaction_str(self):
        self.assertEqual(str(self.transaction), f"{self.transaction.buyer.username} - {self.transaction.crop.crop_type.name} from {self.transaction.crop.farmer.username} - {self.transaction.total_price}")


class TestEWalletTopUpModel(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='user',
            password='password',
            role='user')
        self.topup = EWalletTopUp.objects.create(
            user=self.user,
            amount=100.00,
            status='completed'
        )

    def test_topup_str(self):
        expected = f"{self.topup.user.username} - {self.topup.amount} - {self.topup.status}"
        self.assertEqual(str(self.topup), expected)