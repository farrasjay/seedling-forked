from django.contrib.auth.models import AbstractUser
from django.db import models
from django.core.validators import MinValueValidator
from decimal import Decimal

class CustomUser(AbstractUser):
    ROLE_CHOICES = [
        ('user', 'Pembeli'),
        ('admin', 'Petani'),
    ]
    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default='user')
    ewallet_balance = models.DecimalField(max_digits=10, decimal_places=2, default=0)

    groups = models.ManyToManyField(
        "auth.Group",
        related_name="seedling_user_groups",
        blank=True
    )
    user_permissions = models.ManyToManyField(
        "auth.Permission",
        related_name="seedling_user_permissions",
        blank=True
    )

    def is_admin(self):
        return self.role == 'admin'

    def is_user(self):
        return self.role == 'user'

class CropType(models.Model):
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return self.name
        
    @property
    def total_stock(self):
        return sum(crop.stock for crop in self.crops.all())
        
    @property
    def lowest_price(self):
        crops = self.crops.filter(stock__gt=0)
        if crops.exists():
            return min(crop.price_per_unit for crop in crops)
        return None

class Crop(models.Model):
    crop_type = models.ForeignKey(CropType, on_delete=models.CASCADE, related_name='crops')
    price_per_unit = models.DecimalField(max_digits=10, decimal_places=2, validators=[MinValueValidator(Decimal('0.01'))])
    stock = models.PositiveIntegerField(default=0)
    farmer = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='crops')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ('crop_type', 'farmer')

    def __str__(self):
        return f"{self.crop_type.name} by {self.farmer.username} (Stock: {self.stock})"

class Transaction(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('completed', 'Completed'),
        ('cancelled', 'Cancelled'),
    ]
    TYPE_CHOICES = [
        ('purchase', 'Purchase'),
        ('pre_order', 'Pre-Order'),
    ]
    
    buyer = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='purchases')
    crop = models.ForeignKey(Crop, on_delete=models.CASCADE, related_name='transactions')
    quantity = models.PositiveIntegerField(default=1)
    total_price = models.DecimalField(max_digits=10, decimal_places=2)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default='pending')
    transaction_type = models.CharField(max_length=10, choices=TYPE_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.buyer.username} - {self.crop.crop_type.name} from {self.crop.farmer.username} - {self.total_price}"

class EWalletTopUp(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('completed', 'Completed'),
        ('cancelled', 'Cancelled'),
    ]
    
    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='topups')
    amount = models.DecimalField(max_digits=10, decimal_places=2, validators=[MinValueValidator(Decimal('0.01'))])
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default='pending')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.user.username} - {self.amount} - {self.status}"