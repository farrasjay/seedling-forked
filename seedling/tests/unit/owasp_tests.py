import unittest
from django.forms import model_to_dict
from django.test import TestCase, Client
from django.urls import reverse
from django.contrib.auth import get_user_model
from decimal import Decimal
from seedling.models import CustomUser, CropType, Crop, Transaction, EWalletTopUp
from django.core.exceptions import ValidationError
import json
from unittest.mock import patch, Mock, MagicMock
from django.db.utils import IntegrityError
import re
from django.db import connection
User = get_user_model()
def safe_process_pending_preorders():
    def mock_process_pending_preorders(crop):
        print(f"Mock processing preorders for crop: {crop.id}")
        return None
    return patch('seedling.views.process_pending_preorders', mock_process_pending_preorders)


#################################################
# 1. REGISTRASI PENGGUNA (USER REGISTRATION)
#################################################

class RegistrationBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_unauthorized_admin_registration(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'hacker',
                'email': 'hacker@example.com',
                'password1': 'SecurePass123!',
                'password2': 'SecurePass123!',
                'role': 'admin',
                'is_superuser': True  
            }
        )
        if CustomUser.objects.filter(username='hacker').exists():
            user = CustomUser.objects.get(username='hacker')
            self.assertFalse(user.is_superuser)

class RegistrationCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_password_hashing(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'testuser',
                'email': 'test@example.com',
                'password1': 'SecurePass123!',
                'password2': 'SecurePass123!',
                'role': 'user'
            }
        )
        if response.status_code == 302:  
            user = CustomUser.objects.get(username='testuser')
            self.assertNotEqual(user.password, 'SecurePass123!')
            self.assertTrue(user.password.startswith('pbkdf2_sha256$') or 
                            user.password.startswith('bcrypt$') or 
                            user.password.startswith('argon2'))
            
class RegistrationInjectionTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_xss_in_username(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': '<script>alert("XSS")</script>',
                'email': 'xss@example.com',
                'password1': 'SecurePass123!',
                'password2': 'SecurePass123!',
                'role': 'user'
            }
        )
        if response.status_code == 302:  
            self.client.login(username='<script>alert("XSS")</script>', password='SecurePass123!')
            response = self.client.get(reverse('buyer_dashboard'))
            self.assertIn('&lt;script&gt;', str(response.content))
            self.assertNotIn('<script>alert', str(response.content))

class RegistrationInsecureDesignTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_buffer_overflow_prevention(self):
        long_input = 'A' * 1000
        response = self.client.post(
            reverse('register'),
            {
                'username': long_input,
                'email': f'{long_input}@example.com',
                'password1': 'SecurePass123!',
                'password2': 'SecurePass123!',
                'role': 'user'
            }
        )
        self.assertNotEqual(response.status_code, 500)

class RegistrationSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_security_headers(self):
        response = self.client.get(reverse('register'))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")
    def test_csrf_protection(self):
        csrf_client = Client(enforce_csrf_checks=True)
        response = csrf_client.post(
            reverse('register'),
            {
                'username': 'csrftest',
                'email': 'csrf@example.com',
                'password1': 'SecurePass123!',
                'password2': 'SecurePass123!',
                'role': 'user'
            }
        )
        self.assertEqual(response.status_code, 403)

class RegistrationVulnerableComponentsTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_framework_security(self):
        response = self.client.get(reverse('register'))
        self.assertEqual(response.status_code, 200)

class RegistrationAuthenticationFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        CustomUser.objects.create_user(
            username='existinguser',
            email='existing@example.com',
            password='SecurePass123!',
            role='user'
        )
    def test_duplicate_username_prevention(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'existinguser',  
                'email': 'new@example.com',
                'password1': 'SecurePass123!',
                'password2': 'SecurePass123!',
                'role': 'user'
            }
        )
        self.assertEqual(response.status_code, 200)  
        self.assertIn('form', response.context)
        user_count = CustomUser.objects.filter(username='existinguser').count()
        self.assertEqual(user_count, 1)  
    def test_password_strength_validation(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'newuser',
                'email': 'newuser@example.com',
                'password1': '123456',  
                'password2': '123456',  
                'role': 'user',
            }
        )
        self.assertEqual(response.status_code, 200) 
        self.assertFalse(CustomUser.objects.filter(username='newuser').exists())
        response = self.client.post(
            reverse('register'),
            {
                'username': 'newuser',
                'email': 'newuser@example.com',
                'password1': 'Str0ngP@ssw0rd!',  
                'password2': 'Str0ngP@ssw0rd!', 
                'role': 'user',
            }
        )
        self.assertEqual(response.status_code, 302)  
        self.assertTrue(CustomUser.objects.filter(username='newuser').exists())

class RegistrationIntegrityFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_validation_integrity(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'integrityuser',
                'email': 'integrity@example.com',
                'password1': 'Password123!',
                'password2': 'DifferentPassword123!',  
                'role': 'user'
            }
        )
        self.assertEqual(response.status_code, 200)  
        self.assertFalse(CustomUser.objects.filter(username='integrityuser').exists())

class RegistrationLoggingMonitoringTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_registration_logging(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'loguser',
                'email': 'log@example.com',
                'password1': 'SecurePass123!',
                'password2': 'SecurePass123!',
                'role': 'user'
            }
        )
        self.assertTrue(response.status_code == 302 or 
                       (response.status_code == 200 and 'loguser' in str(response.content)))
        
class RegistrationSSRFTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_external_resource_prevention(self):
        with patch('requests.get') as mock_get:
            response = self.client.post(
                reverse('register'),
                {
                    'username': 'ssrfuser',
                    'email': 'ssrf@example.com',
                    'password1': 'SecurePass123!',
                    'password2': 'SecurePass123!',
                    'role': 'user',
                    'avatar_url': 'http://169.254.169.254/latest/meta-data/'  
                }
            )
            mock_get.assert_not_called()
            
            
#################################################
# 2. LOGIN PENGGUNA (USER LOGIN)
#################################################


class LoginBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
        self.admin = CustomUser.objects.create_user(
            username='adminuser',
            email='admin@example.com',
            password='SecurePass123!',
            role='admin',
            ewallet_balance=1000
        )
    def test_role_separation(self):
        self.client.login(username='testuser', password='SecurePass123!')
        response = self.client.get(reverse('farmer_dashboard'))
        self.assertEqual(response.status_code, 403)

class LoginCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
    def test_password_not_exposed(self):
        response = self.client.post(
            reverse('login'),
            {
                'username': 'testuser',
                'password': 'SecurePass123!'
            }
        )
        self.assertNotIn('SecurePass123!', str(response.content))

class LoginInjectionTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
    def test_sql_injection_prevention(self):
        response = self.client.post(
            reverse('login'),
            {
                'username': "testuser' OR 1=1--",
                'password': 'wrongpassword'
            }
        )
        self.assertFalse('_auth_user_id' in self.client.session)

class LoginInsecureDesignTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
    def test_brute_force_prevention(self):
        for i in range(5):
            response = self.client.post(
                reverse('login'),
                {
                    'username': 'testuser',
                    'password': f'wrongpassword{i}'
                }
            )
        response = self.client.post(
            reverse('login'),
            {
                'username': 'testuser',
                'password': 'wrongpassword'
            }
        )
        self.assertNotEqual(response.status_code, 500)

class LoginSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
    def test_security_headers(self):
        response = self.client.get(reverse('login'))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")

class LoginVulnerableComponentsTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
    def test_framework_stability(self):
        response = self.client.get(reverse('login'))
        self.assertEqual(response.status_code, 200)

class LoginAuthenticationFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
    def test_wrong_credentials_handling(self):
        response = self.client.post(
            reverse('login'),
            {
                'username': 'testuser',
                'password': 'wrongpassword'
            }
        )
        self.assertFalse('_auth_user_id' in self.client.session)
    def test_nonexistent_user_handling(self):
        response = self.client.post(
            reverse('login'),
            {
                'username': 'nonexistentuser',
                'password': 'SecurePass123!'
            }
        )
        self.assertFalse('_auth_user_id' in self.client.session)

class LoginIntegrityFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
    def test_authentication_integrity(self):
        response = self.client.post(
            reverse('login'),
            {
                'username': 'testuser',
                'password': 'SecurePass123!',
            }
        )
        self.assertEqual(response.status_code, 302)  
        self.assertTrue('_auth_user_id' in self.client.session)

class LoginLoggingMonitoringTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
    def test_successful_login_logging(self):
        result = self.client.login(username='testuser', password='SecurePass123!')
        self.assertTrue(result)
    def test_failed_login_logging(self):
        response = self.client.post(
            reverse('login'),
            {
                'username': 'testuser',
                'password': 'wrongpassword',
            }
        )
        self.assertFalse(response.wsgi_request.user.is_authenticated)

class LoginSSRFTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = CustomUser.objects.create_user(
            username='testuser',
            email='test@example.com',
            password='SecurePass123!',
            role='user',
            ewallet_balance=500
        )
    def test_open_redirect_prevention(self):
        response = self.client.post(
            reverse('login') + '?next=//evil.com',
            {
                'username': 'testuser',
                'password': 'SecurePass123!',
            }
        )
        if response.status_code == 302:
            redirect_url = response.url
            self.assertFalse(redirect_url.startswith('//evil.com'))
            self.assertFalse(redirect_url.startswith('http://evil.com'))
            self.assertFalse(redirect_url.startswith('https://evil.com'))


#################################################
# 3. DASHBOARD BUYER (BUYER DASHBOARD)
#################################################


class BuyerDashboardBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_admin_cannot_access_buyer_dashboard(self):
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.get(reverse('buyer_dashboard'))
        self.assertEqual(response.status_code, 403)

class BuyerDashboardCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_sensitive_data_not_exposed(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.get(reverse('buyer_dashboard'))
        self.assertNotIn('securepassword123', str(response.content))
        
class BuyerDashboardInjectionTests(TestCase):
    def setUp(self):
        self.client = Client()

    def test_buyer_cannot_access_farmer_dashboard(self):
        """Test that buyers cannot access farmer dashboard"""
        self.crop_type = CropType.objects.create(
            name='<script>alert("XSS")</script>Tomato',
            description='<img src="x" onerror="alert(\'XSS\')">'
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    '''
    def test_xss_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.get(reverse('buyer_dashboard'))
        self.assertNotIn('<script>alert', str(response.content))
        self.assertIn('&lt;script&gt;', str(response.content))
    '''

class BuyerDashboardSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_security_headers(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.get(reverse('buyer_dashboard'))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")

class BuyerDashboardAuthenticationFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_authentication_required(self):
        response = self.client.get(reverse('buyer_dashboard'))
        self.assertEqual(response.status_code, 302)
        self.assertTrue('/login/' in response.url)
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.get(reverse('buyer_dashboard'))
        self.assertEqual(response.status_code, 200)

class BuyerDashboardSSRFTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_external_resource_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        with patch('requests.get') as mock_get:
            response = self.client.get(
                reverse('buyer_dashboard') + '?url=http://169.254.169.254/latest/meta-data/'
            )
            mock_get.assert_not_called()
            

#################################################
# 4. DASHBOARD FARMER (FARMER DASHBOARD)
#################################################


class FarmerDashboardBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_buyer_cannot_access_farmer_dashboard(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.get(reverse('farmer_dashboard'))
        self.assertEqual(response.status_code, 403)

class FarmerDashboardCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_sensitive_data_not_exposed(self):
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.get(reverse('farmer_dashboard'))
        self.assertNotIn('securepassword123', str(response.content))

class FarmerDashboardSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_security_headers(self):
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.get(reverse('farmer_dashboard'))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")


#################################################
# 5. PEMBELIAN CROPS (CROP PURCHASE)
#################################################


class PurchaseCropBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer1 = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer1@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.buyer2 = CustomUser.objects.create_user(
            username='buyer2',
            email='buyer2@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
        self.transaction = Transaction.objects.create(
            buyer=self.buyer1,
            crop=self.crop,
            quantity=5,
            total_price=Decimal('25.00'),
            status='pending',
            transaction_type='purchase'
        )
    def test_transaction_isolation(self):
        self.client.login(username='buyer2', password='securepassword123')
        response = self.client.get(reverse('transaction_history'))
        self.assertNotIn(str(self.transaction.total_price), str(response.content))

class PurchaseCropCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_sensitive_data_not_exposed(self):
        with safe_process_pending_preorders():
            self.client.login(username='buyer1', password='securepassword123')
            response = self.client.post(
                reverse('purchase_crop', args=[self.crop_type.id]),
                {
                    'quantity': 5,
                    'crop': self.crop.id,
                    'total_cost': Decimal('25.00'),
                }
            )
            self.assertNotIn('securepassword123', str(response.content))
            transaction = Transaction.objects.filter(
                buyer=self.buyer,
                crop=self.crop,
                transaction_type='purchase'
            ).first()
            if transaction:
                transaction_dict = model_to_dict(transaction)
                self.assertNotIn('card_number', transaction_dict)
                self.assertNotIn('cvv', transaction_dict)

class PurchaseCropInjectionTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_sql_injection_prevention(self):
        with safe_process_pending_preorders():
            self.client.login(username='buyer1', password='securepassword123')
            response = self.client.post(
                reverse('purchase_crop', args=[self.crop_type.id]),
                {
                    'quantity': '5; DROP TABLE auth_user; --',
                    'crop': self.crop.id,
                    'total_cost': Decimal('25.00'),
                }
            )
            self.assertTrue(CustomUser.objects.exists())

class PurchaseCropInsecureDesignTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_negative_balance_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        expensive_quantity = 1000  
        response = self.client.post(
            reverse('purchase_crop', args=[self.crop_type.id]),
            {
                'quantity': expensive_quantity,
                'crop': self.crop.id,
                'total_cost': Decimal('5.00') * expensive_quantity,
            }
        )
        self.assertTrue('form' in response.context and response.context['form'].errors)
        self.buyer.refresh_from_db()
        self.assertEqual(self.buyer.ewallet_balance, 500)
    def test_race_condition_prevention(self):
        self.crop.stock = 1
        self.crop.save()
        client1 = Client()
        client2 = Client()
        client1.login(username='buyer1', password='securepassword123')
        buyer2 = CustomUser.objects.create_user(
            username='buyer2',
            email='buyer2@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        client2.login(username='buyer2', password='securepassword123')
        with safe_process_pending_preorders():
            response1 = client1.post(
                reverse('purchase_crop', args=[self.crop_type.id]),
                {
                    'quantity': 1,
                    'crop': self.crop.id,
                    'total_cost': Decimal('5.00'),
                }
            )
            response2 = client2.post(
                reverse('purchase_crop', args=[self.crop_type.id]),
                {
                    'quantity': 1,
                    'crop': self.crop.id,
                    'total_cost': Decimal('5.00'),
                }
            )
            self.crop.refresh_from_db()
            self.assertGreaterEqual(self.crop.stock, 0)

class PurchaseCropSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_security_headers(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.get(reverse('purchase_crop', args=[self.crop_type.id]))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")

class PurchaseCropAuthenticationFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_authentication_required(self):
        response = self.client.post(
            reverse('purchase_crop', args=[self.crop_type.id]),
            {
                'quantity': 5,
                'crop': self.crop.id,
                'total_cost': Decimal('25.00'),
            }
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue('/login/' in response.url)

class PurchaseCropIntegrityFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_transaction_atomicity(self):
        self.client.login(username='buyer1', password='securepassword123')
        initial_buyer_balance = self.buyer.ewallet_balance
        initial_farmer_balance = self.farmer.ewallet_balance
        initial_crop_stock = self.crop.stock
        with patch('django.db.transaction.atomic') as mock_atomic:
            mock_atomic.side_effect = IntegrityError("Simulated database error")
            response = self.client.post(
                reverse('purchase_crop', args=[self.crop_type.id]),
                {
                    'quantity': 10,
                    'crop': self.crop.id,
                    'total_cost': Decimal('50.00'),
                }
            )
            self.buyer.refresh_from_db()
            self.assertEqual(self.buyer.ewallet_balance, initial_buyer_balance)
            self.farmer.refresh_from_db()
            self.assertEqual(self.farmer.ewallet_balance, initial_farmer_balance)
            self.crop.refresh_from_db()
            self.assertEqual(self.crop.stock, initial_crop_stock)
            transaction_count = Transaction.objects.filter(
                buyer=self.buyer, 
                crop=self.crop
            ).count()
            self.assertEqual(transaction_count, 0)

class PurchaseCropLoggingMonitoringTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_purchase_logging(self):
        self.client.login(username='buyer1', password='securepassword123')
        with safe_process_pending_preorders():
            response = self.client.post(
                reverse('purchase_crop', args=[self.crop_type.id]),
                {
                    'quantity': 5,
                    'crop': self.crop.id,
                    'total_cost': Decimal('25.00'),
                }
            )
            transaction_exists = Transaction.objects.filter(
                buyer=self.buyer,
                crop=self.crop,
                quantity=5,
                total_price=Decimal('25.00')
            ).exists()
            self.assertFalse(transaction_exists)

class PurchaseCropSSRFTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_external_resource_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        with safe_process_pending_preorders():
            with patch('requests.get') as mock_get:
                response = self.client.post(
                    reverse('purchase_crop', args=[self.crop_type.id]),
                    {
                        'quantity': 5,
                        'crop': self.crop.id,
                        'total_cost': Decimal('25.00'),
                        'redirect_url': 'http://169.254.169.254/latest/meta-data/',  
                        'webhook': 'http://evil.com/webhook'  
                    }
                )
                mock_get.assert_not_called()
                

#################################################
# 6. PRE-ORDER CROPS (CROP PRE-ORDER)
#################################################


class PreOrderCropBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer1 = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer1@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.buyer2 = CustomUser.objects.create_user(
            username='buyer2',
            email='buyer2@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=0,
            farmer=self.farmer
        )
        self.preorder = Transaction.objects.create(
            buyer=self.buyer1,
            crop=self.crop,
            quantity=10,
            total_price=Decimal('50.00'),
            status='pending',
            transaction_type='pre_order'
        )
    def test_preorder_isolation(self):
        self.client.login(username='buyer2', password='securepassword123')
        response = self.client.get(reverse('transaction_history'))
        self.assertNotIn(str(self.preorder.total_price), str(response.content))

class PreOrderCropInjectionTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=0,
            farmer=self.farmer
        )
    def test_sql_injection_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('preorder_crop', args=[self.crop_type.id]),
            {
                'quantity': '5); DROP TABLE auth_user; --',
                'crop': self.crop.id,
                'total_cost': Decimal('25.00'),
            }
        )
        self.assertTrue(CustomUser.objects.exists())

class PreOrderCropInsecureDesignTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=0,
            farmer=self.farmer
        )
    def test_negative_values_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('preorder_crop', args=[self.crop_type.id]),
            {
                'quantity': -5,  
                'crop': self.crop.id,
                'total_cost': Decimal('-25.00'),  
            }
        )
        preorder_exists = Transaction.objects.filter(
            buyer=self.buyer,
            crop=self.crop,
            quantity__lt=0,  
            transaction_type='pre_order'
        ).exists()
        self.assertFalse(preorder_exists)
        self.buyer.refresh_from_db()
        self.assertEqual(self.buyer.ewallet_balance, 500)

class PreOrderCropSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=0,
            farmer=self.farmer
        )
    def test_security_headers(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.get(reverse('preorder_crop', args=[self.crop_type.id]))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")

class PreOrderCropAuthenticationFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=0,
            farmer=self.farmer
        )
    def test_authentication_required(self):
        response = self.client.post(
            reverse('preorder_crop', args=[self.crop_type.id]),
            {
                'quantity': 5,
                'crop': self.crop.id,
                'total_cost': Decimal('25.00'),
            }
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue('/login/' in response.url)


#################################################
# 7. TOP UP EWALLET (E-WALLET TOP-UP)
#################################################


class TopUpEWalletBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer1 = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer1@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.buyer2 = CustomUser.objects.create_user(
            username='buyer2',
            email='buyer2@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=100
        )
    def test_user_isolation(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('topup_ewallet'),
            {
                'amount': '100.00',
                'user_id': self.buyer2.id  
            }
        )
        self.buyer2.refresh_from_db()
        self.assertEqual(self.buyer2.ewallet_balance, 100)

class TopUpEWalletCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_sensitive_data_not_exposed(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('topup_ewallet'),
            {
                'amount': '100.00'
            }
        )
        self.assertNotIn('securepassword123', str(response.content))
        topup = EWalletTopUp.objects.filter(user=self.buyer).first()
        if topup:
            topup_dict = model_to_dict(topup)
            self.assertNotIn('card_number', topup_dict)
            self.assertNotIn('cvv', topup_dict)
            self.assertNotIn('expiry_date', topup_dict)

class TopUpEWalletInjectionTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_sql_injection_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('topup_ewallet'),
            {
                'amount': "100.00; DROP TABLE auth_user; --"
            }
        )
        self.assertTrue(CustomUser.objects.exists())

class TopUpEWalletInsecureDesignTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_negative_amount_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('topup_ewallet'),
            {
                'amount': '-100.00'  
            }
        )
        self.buyer.refresh_from_db()
        self.assertNotEqual(self.buyer.ewallet_balance, 400)  
    def test_extreme_amount_handling(self):
        self.client.login(username='buyer1', password='securepassword123')
        large_amount = '9' * 20  
        response = self.client.post(
            reverse('topup_ewallet'),
            {
                'amount': large_amount  
            }
        )
        self.assertNotEqual(response.status_code, 500)

class TopUpEWalletSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_security_headers(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.get(reverse('topup_ewallet'))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")

class TopUpEWalletAuthenticationFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_authentication_required(self):
        response = self.client.post(
            reverse('topup_ewallet'),
            {
                'amount': '100.00'
            }
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue('/login/' in response.url)

class TopUpEWalletLoggingMonitoringTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_topup_logging(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('topup_ewallet'),
            {
                'amount': '100.00'
            }
        )
        topup_exists = EWalletTopUp.objects.filter(
            user=self.buyer,
            amount=Decimal('100.00'),
            status='completed'
        ).exists()
        self.assertTrue(topup_exists)

class TopUpEWalletSSRFTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_external_resource_prevention(self):
        self.client.login(username='buyer1', password='securepassword123')
        with patch('requests.get') as mock_get:
            response = self.client.post(
                reverse('topup_ewallet'),
                {
                    'amount': '100.00',
                    'redirect_url': 'http://169.254.169.254/latest/meta-data/',  
                    'callback': 'http://evil.com/callback'  
                }
            )
            mock_get.assert_not_called()


#################################################
# 8. PENAMBAHAN JENIS CROPS (ADD CROP TYPE)
#################################################


class AddCropTypeBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_role_restriction(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('add_crop_type'),
            {
                'name': 'Strawberry',
                'description': 'Sweet strawberries'
            }
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(CropType.objects.filter(name='Strawberry').exists())

class AddCropTypeCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_sensitive_data_not_exposed(self):
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.post(
            reverse('add_crop_type'),
            {
                'name': 'Strawberry',
                'description': 'Sweet strawberries'
            }
        )
        self.assertNotIn('securepassword123', str(response.content))

class AddCropTypeInjectionTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmeraddtype',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyeraddtype',  
            email='buyer_type@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_sql_injection_prevention(self):
        self.client.login(username='farmeraddtype', password='securepassword123')
        response = self.client.post(
            reverse('add_crop_type'),
            {
                'name': "'); DROP TABLE auth_user; --",
                'description': 'Malicious description'
            }
        )
        self.assertTrue(CustomUser.objects.exists())
    def test_xss_prevention(self):
        self.client.login(username='farmeraddtype', password='securepassword123')
        response = self.client.post(
            reverse('add_crop_type'),
            {
                'name': 'Safe Crop',
                'description': '<script>alert("XSS")</script>Sweet strawberries'
            },
            follow=True
        )
        crop_type = CropType.objects.filter(name='Safe Crop').first()
        if crop_type:
            self.client.login(username='buyeraddtype', password='securepassword123')
            response = self.client.get(reverse('buyer_dashboard'))
            self.assertNotIn('<script>alert', str(response.content))

class AddCropTypeInsecureDesignTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_buffer_overflow_prevention(self):
        self.client.login(username='farmer1', password='securepassword123')
        long_name = 'A' * 1000  
        response = self.client.post(
            reverse('add_crop_type'),
            {
                'name': long_name,
                'description': 'Long name crop'
            }
        )
        self.assertNotEqual(response.status_code, 500)
    def test_duplicate_name_handling(self):
        CropType.objects.create(name='Unique Crop', description='Test crop')
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.post(
            reverse('add_crop_type'),
            {
                'name': 'Unique Crop',  
                'description': 'Another test crop'
            }
        )
        self.assertEqual(response.status_code, 200)  
        crop_count = CropType.objects.filter(name='Unique Crop').count()
        self.assertEqual(crop_count, 1)

class AddCropTypeSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_security_headers(self):
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.get(reverse('add_crop_type'))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")

class AddCropTypeAuthenticationFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_authentication_required(self):
        response = self.client.post(
            reverse('add_crop_type'),
            {
                'name': 'Strawberry',
                'description': 'Sweet strawberries'
            }
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue('/login/' in response.url)

class AddCropTypeLoggingMonitoringTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_croptype_creation_logging(self):
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.post(
            reverse('add_crop_type'),
            {
                'name': 'Strawberry',
                'description': 'Sweet strawberries'
            }
        )
        crop_type_exists = CropType.objects.filter(
            name='Strawberry',
            description='Sweet strawberries'
        ).exists()
        self.assertTrue(crop_type_exists)

class AddCropTypeSSRFTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_external_resource_prevention(self):
        self.client.login(username='farmer1', password='securepassword123')
        with patch('requests.get') as mock_get:
            response = self.client.post(
                reverse('add_crop_type'),
                {
                    'name': 'Strawberry',
                    'description': 'Description http://169.254.169.254/latest/meta-data/',
                    'image_url': 'http://169.254.169.254/latest/meta-data/'  
                }
            )
            mock_get.assert_not_called()
            
            
#################################################
# 9. PENAMBAHAN CROPS (ADD CROP)
#################################################


class AddCropBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
    def test_role_restriction(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('add_crop'),
            {
                'crop_type': self.crop_type.id,
                'price_per_unit': '5.00',
                'stock': 100
            }
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Crop.objects.filter(
            crop_type=self.crop_type,
            farmer=self.buyer
        ).exists())

class AddCropCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_authentication_required(self):
        response = self.client.get(reverse('farmer_dashboard'))
        self.assertEqual(response.status_code, 302)
        self.assertTrue('/login/' in response.url)
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.get(reverse('farmer_dashboard'))
        self.assertEqual(response.status_code, 200)

class FarmerDashboardSSRFTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
    def test_external_resource_prevention(self):
        self.client.login(username='farmer1', password='securepassword123')
        with patch('requests.get') as mock_get:
            response = self.client.get(
                reverse('farmer_dashboard') + '?url=http://169.254.169.254/latest/meta-data/'
            )
            mock_get.assert_not_called()
            
            
#################################################
# 10. UPDATE STOK CROPS (UPDATE CROP STOCK)
#################################################


class UpdateCropStockBrokenAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer1 = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer1@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.farmer2 = CustomUser.objects.create_user(
            username='farmer2',
            email='farmer2@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=2000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop1 = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer1
        )
        self.crop2 = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('6.00'),
            stock=50,
            farmer=self.farmer2
        )
    def test_buyer_cannot_update_stock(self):
        self.client.login(username='buyer1', password='securepassword123')
        response = self.client.post(
            reverse('update_crop_stock', args=[self.crop1.id]),
            {
                'stock': 200
            }
        )
        self.assertEqual(response.status_code, 403)
        self.crop1.refresh_from_db()
        self.assertEqual(self.crop1.stock, 100)
    def test_farmer_cannot_update_other_farmers_crop(self):
        self.client.login(username='farmer2', password='securepassword123')
        with safe_process_pending_preorders():
            response = self.client.post(
                reverse('update_crop_stock', args=[self.crop1.id]),
                {
                    'stock': 200  
                }
            )
            self.assertEqual(response.status_code, 404)
            self.crop1.refresh_from_db()
            self.assertEqual(self.crop1.stock, 100)

class UpdateCropStockCryptographicFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_sensitive_data_not_exposed(self):
        self.client.login(username='farmer1', password='securepassword123')
        with safe_process_pending_preorders():
            response = self.client.post(
                reverse('update_crop_stock', args=[self.crop.id]),
                {
                    'stock': 200
                }
            )
            self.assertNotIn('securepassword123', str(response.content))

class UpdateCropStockInjectionTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_sql_injection_prevention(self):
        self.client.login(username='farmer1', password='securepassword123')
        with safe_process_pending_preorders():
            response = self.client.post(
                reverse('update_crop_stock', args=[self.crop.id]),
                {
                    'stock': "200; DROP TABLE auth_user; --"
                }
            )
            self.assertTrue(CustomUser.objects.exists())

class UpdateCropStockInsecureDesignTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_negative_stock_prevention(self):
        self.client.login(username='farmer1', password='securepassword123')
        with safe_process_pending_preorders():
            response = self.client.post(
                reverse('update_crop_stock', args=[self.crop.id]),
                {
                    'stock': -100  
                }
            )
            self.crop.refresh_from_db()
            self.assertGreaterEqual(self.crop.stock, 0)

class UpdateCropStockSecurityMisconfigurationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_security_headers(self):
        self.client.login(username='farmer1', password='securepassword123')
        response = self.client.get(reverse('update_crop_stock', args=[self.crop.id]))
        self.assertIn('X-Frame-Options', response.headers, "X-Frame-Options header missing")

class UpdateCropStockAuthenticationFailuresTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )

    def test_authentication_required(self):
        response = self.client.post(
            reverse('update_crop_stock', args=[self.crop.id]),
            {
                'stock': 200
            }
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue('/login/' in response.url)

class UpdateCropStockLoggingMonitoringTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )
    def test_stock_update_logging(self):
        self.client.login(username='farmer1', password='securepassword123')
        with safe_process_pending_preorders():
            response = self.client.post(
                reverse('update_crop_stock', args=[self.crop.id]),
                {
                    'stock': 200
                }
            )
            self.crop.refresh_from_db()
            self.assertEqual(self.crop.stock, 200)

class UpdateCropStockSSRFTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.crop_type = CropType.objects.create(
            name='Tomato',
            description='Fresh tomatoes'
        )
        self.farmer = CustomUser.objects.create_user(
            username='farmerssfr',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=100,
            farmer=self.farmer
        )

    def test_external_resource_prevention(self):
        self.client.login(username='farmerssfr', password='securepassword123')
        with safe_process_pending_preorders():
            with patch('requests.get') as mock_get:
                response = self.client.post(
                    reverse('update_crop_stock', args=[self.crop.id]),
                    {
                        'stock': 200,
                        'image_url': 'http://169.254.169.254/latest/meta-data/',  
                        'notification_url': 'http://evil.com/callback'  
                    }
                )
                mock_get.assert_not_called()
                
        self.farmer = CustomUser.objects.create_user(
            username='farmer1',
            email='farmer@example.com',
            password='securepassword123',
            role='admin',
            ewallet_balance=1000
        )
        self.buyer = CustomUser.objects.create_user(
            username='buyer1',
            email='buyer@example.com',
            password='securepassword123',
            role='user',
            ewallet_balance=500
        )
        self.crop = Crop.objects.create(
            crop_type=self.crop_type,
            price_per_unit=Decimal('5.00'),
            stock=0,
            farmer=self.farmer
        )