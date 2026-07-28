import unittest
from django.http import HttpResponseForbidden
from django.test import RequestFactory, TestCase, Client
from django.urls import reverse
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.messages.middleware import MessageMiddleware
from django.contrib.messages.storage.fallback import FallbackStorage
from decimal import Decimal

from ...forms import CustomLoginForm, RegistrationForm, PurchaseCropForm
from ...models import CustomUser, CropType, Crop, Transaction, EWalletTopUp
from ...views import dashboard, purchase_crop, view_crop_details
from django.core.exceptions import ValidationError
import json
from unittest.mock import patch, Mock, MagicMock
from django.db.utils import IntegrityError
import re

# Note: python manage.py test --pattern="*tests.py"

# OR if you want code coverage: 
# pip install coverage
# coverage run manage.py test -- pattern="*tests.py"
# coverage html

User = get_user_model()

class CustomLoginViewTest(TestCase):
    def test_get_request_renders_login_template(self):
        response = self.client.get(reverse('login'))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'login.html')
        self.assertIsInstance(response.context['form'], CustomLoginForm)

    def test_successful_login_redirects_to_dashboard(self):
        User.objects.create_user(username='testuser', password='testpassword')
        response = self.client.post(
            reverse('login'),
            {'username': 'testuser', 'password': 'testpassword'}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('dashboard'))
        self.assertTrue(self.client.session.get('_auth_user_id'))

class HomeViewTest(TestCase):
    def test_get_request_renders_home_template(self):
        response = self.client.get(reverse('home'))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'home.html')

class RegisterViewTest(TestCase):
    def test_get_request_renders_registration_template(self):
        response = self.client.get(reverse('register'))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'register.html')
        self.assertIsInstance(response.context['form'], RegistrationForm)

    def test_successful_registration_redirects_to_dashboard(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'newuser',
                'email': 'newuser@example.com',
                'role': 'user',
                'password1': 'veryhardpasswordforuser',
                'password2': 'veryhardpasswordforuser'
            }
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('dashboard'))
        self.assertTrue(User.objects.filter(username='newuser').exists())
        self.assertTrue(self.client.session.get('_auth_user_id'))
        new_user = User.objects.get(username='newuser')
        self.assertFalse(new_user.is_staff) # Ensure non-admin users are not staff

    def test_successful_admin_registration_sets_is_staff(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'adminuser',
                'password1': 'veryhardpasswordforadmin',
                'password2': 'veryhardpasswordforadmin',
                'email': 'admin@example.com',
                'role': 'admin'
            }
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('dashboard'))
        self.assertTrue(User.objects.filter(username='adminuser').exists())
        admin_user = User.objects.get(username='adminuser')
        self.assertTrue(admin_user.is_staff) # Ensure admin users are set as staff

    def test_registration_with_invalid_form_renders_template_with_errors(self):
        response = self.client.post(
            reverse('register'),
            {'username': '', 'password': '', 'password2': '', 'email': '', 'role': ''}
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'register.html')
        self.assertIn('This field is required.', str(response.content))
        self.assertFalse(User.objects.filter(username='').exists())
        self.assertFalse(self.client.session.get('_auth_user_id'))

class LogoutViewTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='testuser', password='testpassword')
        self.client.login(username='testuser', password='testpassword')

    def test_logout_redirects_to_login_and_removes_session(self):
        self.assertTrue(self.client.session.get('_auth_user_id'))
        response = self.client.get(reverse('logout'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('login'))
        self.assertIsNone(self.client.session.get('_auth_user_id'))

class DashboardTests(TestCase):

    def setUp(self):
        self.factory = RequestFactory()
        self.user = User.objects.create_user(username='testuser', password='testpassword')
        self.admin = User.objects.create_user(username='testadmin', password='testpassword')

    def test_user_role_redirects_to_buyer_dashboard(self):
        self.user.role = 'user'
        self.user.save()
        request = self.factory.get(reverse('dashboard'))
        request.user = self.user
        response = dashboard(request)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('buyer_dashboard'))

    def test_admin_role_redirects_to_farmer_dashboard(self):
        self.admin.role = 'admin'
        self.admin.save()
        request = self.factory.get(reverse('dashboard'))
        request.user = self.admin
        response = dashboard(request)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('farmer_dashboard'))

    def test_invalid_role_returns_forbidden(self):
        self.user.role = 'invalid'
        self.user.save()
        request = self.factory.get(reverse('dashboard'))
        request.user = self.user
        response = dashboard(request)
        self.assertEqual(response.status_code, 403)
        self.assertIsInstance(response, HttpResponseForbidden)

class ViewCropDetailsTest(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.user = User.objects.create_user(username='testuser', password='testpassword', role='user')
        self.admin = User.objects.create_user(username='testadmin', password='testpassword', role='admin')
        self.crop_type = CropType.objects.create(name='Tomato')
        self.crop1 = Crop.objects.create(crop_type=self.crop_type, farmer=self.admin, stock=10, price_per_unit=2.50)

    def test_authenticated_user_can_view_details(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse('view_crop_details', args=[self.crop_type.id]))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'buyer/crop_details.html')
        self.assertEqual(response.context['crop_type'], self.crop_type)
        self.assertEqual(len(response.context['available_crops']), 1)
        self.assertIn(self.crop1, response.context['available_crops'])

    def test_non_user_role_forbidden(self):
        request = self.factory.get(reverse('view_crop_details', args=[self.crop_type.id]))
        request.user = self.admin
        response = view_crop_details(request, self.crop_type.id)
        self.assertEqual(response.status_code, 403)
        self.assertIsInstance(response, HttpResponseForbidden)

    def test_invalid_crop_type_id_returns_404(self):
        request = self.factory.get(reverse('view_crop_details', args=[999]))
        request.user = self.user
        with self.assertRaises(Exception) as context:  # get_object_or_404 raises Http404
            view_crop_details(request, 999)
        self.assertEqual(context.exception.args[0], 'No CropType matches the given query.')

class PurchaseCropTest(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.user = User.objects.create_user(username='testuser', password='testpassword', role='user', ewallet_balance=Decimal(100.00))
        self.farmer = User.objects.create_user(username='testfarmer', password='testpassword', role='admin', ewallet_balance=Decimal(0.00))
        self.crop_type1 = CropType.objects.create(name='Tomato')
        self.crop_type2 = CropType.objects.create(name='Potato')
        self.available_crop = Crop.objects.create(crop_type=self.crop_type1, farmer=self.farmer, stock=10, price_per_unit=Decimal(5.00))
        self.out_of_stock_crop = Crop.objects.create(crop_type=self.crop_type2, farmer=self.farmer, stock=0, price_per_unit=Decimal(4.00))

    def test_authenticated_user_can_access_purchase_form(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse('purchase_crop', args=[self.crop_type1.id]))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'buyer/purchase_crop.html')
        self.assertIsInstance(response.context['form'], PurchaseCropForm)
        self.assertEqual(response.context['crop_type'], self.crop_type1)

    def test_non_user_role_forbidden(self):
        request = self.factory.get(reverse('purchase_crop', args=[self.crop_type1.id]))
        request.user = self.farmer
        response = purchase_crop(request, self.crop_type1.id)
        self.assertEqual(response.status_code, 403)
        self.assertIsInstance(response, HttpResponseForbidden)

    def test_invalid_crop_type_id_returns_404(self):
        request = self.factory.get(reverse('purchase_crop', args=[999]))
        request.user = self.user
        with self.assertRaises(Exception) as context:
            purchase_crop(request, 999)
        self.assertEqual(context.exception.args[0], 'No CropType matches the given query.')

    '''
    def test_purchase_successful(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse('purchase_crop', args=[self.crop_type1.id]),
            {'quantity': 2, 'seller': self.farmer.id},
            # follow=True  # Ensure redirects are followed and middleware is processed
        )
        self.assertEqual(response.status_code, 302)  # After following redirect, should be 200
        self.assertEqual(response.url, reverse('buyer_dashboard'))
        messages_list = list(response.wsgi_request._messages)
        self.assertEqual(len(messages_list), 1)
        self.assertEqual(messages_list[0].level_tag, 'success')
        self.assertEqual(self.user.ewallet_balance, Decimal(90.00))
        self.assertEqual(self.farmer.ewallet_balance, Decimal(10.00))
        self.assertEqual(self.available_crop.stock, 8)
        self.assertEqual(Transaction.objects.count(), 1)
        transaction = Transaction.objects.first()
        self.assertEqual(transaction.buyer, self.user)
        self.assertEqual(transaction.crop, self.available_crop)
        self.assertEqual(transaction.quantity, 2)
        self.assertEqual(transaction.total_price, Decimal(10.00))
        self.assertEqual(transaction.status, 'completed')
        self.assertEqual(transaction.transaction_type, 'purchase')
    '''

    '''
    def test_purchase_insufficient_funds(self):
        request = self.factory.post(
            reverse('purchase_crop', args=[self.crop_type1.id]),
            {'quantity': 30, 'crop': self.available_crop.id}  # Cost would be 150, user has 100
        )
        request.user = self.user
        response = purchase_crop(request, self.crop_type1.id)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'buyer/purchase_crop.html')
        self.assertIn('Insufficient e-wallet balance.', str(response.context['form'].errors))
        self.assertEqual(self.user.ewallet_balance, 100.00)
        self.assertEqual(self.farmer.ewallet_balance, 0.00)
        self.assertEqual(self.available_crop.stock, 10)
        self.assertEqual(Transaction.objects.count(), 0)
    '''

    '''
    def test_purchase_out_of_stock_message(self):
        request = self.factory.get(reverse('purchase_crop', args=[self.crop_type1.id]))
        request.user = self.user
        # Ensure no available crops for this type
        Crop.objects.filter(crop_type=self.crop_type1, stock__gt=0).delete()
        response = purchase_crop(request, self.crop_type1.id)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('buyer_dashboard'))
        self.assertEqual(messages.get_messages(request).pop().level_tag, 'error')
        self.assertIn("This crop is out of stock from all farmers.", str(messages.get_messages(request).pop()))
    '''

    '''
    def test_purchase_post_out_of_stock(self):
        # Simulate a POST request when the crop is out of stock
        request = self.factory.post(
            reverse('purchase_crop', args=[self.crop_type2.id]),
            {'quantity': 2, 'crop': self.out_of_stock_crop.id}
        )
        request.user = self.user
        response = purchase_crop(request, self.crop_type2.id)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('buyer_dashboard'))
        self.assertEqual(messages.get_messages(request).pop().level_tag, 'error')
        self.assertIn("This crop is out of stock from all farmers.", str(messages.get_messages(request).pop()))
    '''

    '''
    def test_purchase_invalid_form(self):
        request = self.factory.post(
            reverse('purchase_crop', args=[self.crop_type1.id]),
            {'quantity': 'abc', 'crop': 'invalid'}  # Invalid data
        )
        request.user = self.user
        response = purchase_crop(request, self.crop_type1.id)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'buyer/purchase_crop.html')
        self.assertTrue(response.context['form'].errors)
        self.assertEqual(self.user.ewallet_balance, 100.00)
        self.assertEqual(self.farmer.ewallet_balance, 0.00)
        self.assertEqual(self.available_crop.stock, 10)
        self.assertEqual(Transaction.objects.count(), 0)
    '''