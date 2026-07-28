from django import forms
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from .models import CustomUser, Crop, EWalletTopUp, CropType
from decimal import Decimal

class RegistrationForm(UserCreationForm):
    ROLE_CHOICES = [
        ('user', 'Pembeli'),
        ('admin', 'Petani'),
    ]
    role = forms.ChoiceField(choices=ROLE_CHOICES, widget=forms.Select(attrs={'class': 'form-control'}), label="Role")
    email = forms.EmailField(required=True, widget=forms.EmailInput(attrs={'class': 'form-control'}))

    class Meta:
        model = CustomUser
        fields = ['username', 'email', 'role', 'password1', 'password2']
        widgets = {
            'username': forms.TextInput(attrs={'class': 'form-control'}),
        }

    def __init__(self, *args, **kwargs):
        super(RegistrationForm, self).__init__(*args, **kwargs)
        self.fields['password1'].widget = forms.PasswordInput(attrs={'class': 'form-control'})
        self.fields['password2'].widget = forms.PasswordInput(attrs={'class': 'form-control'})

class CustomLoginForm(AuthenticationForm):
    username = forms.CharField(label="Username", widget=forms.TextInput(attrs={'class': 'form-control'}))
    password = forms.CharField(label="Password", widget=forms.PasswordInput(attrs={'class': 'form-control'}))

class CropTypeForm(forms.ModelForm):
    class Meta:
        model = CropType
        fields = ['name', 'description']
        widgets = {
            'name': forms.TextInput(attrs={'class': 'form-control'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        }

    def clean_name(self):
        name = self.cleaned_data.get('name')
        if self.instance.pk:
            exists = CropType.objects.filter(name=name).exclude(pk=self.instance.pk).exists()
        else:
            exists = CropType.objects.filter(name=name).exists()
        
        if exists:
            raise forms.ValidationError('Crop type with this name already exists')
        return name

class CropForm(forms.ModelForm):
    class Meta:
        model = Crop
        fields = ['crop_type', 'price_per_unit', 'stock']
        widgets = {
            'crop_type': forms.Select(attrs={'class': 'form-control'}),
            'price_per_unit': forms.NumberInput(attrs={'class': 'form-control', 'min': '0.01', 'step': '0.01'}),
            'stock': forms.NumberInput(attrs={'class': 'form-control', 'min': '0'}),
        }
    
    def __init__(self, *args, **kwargs):
        user = kwargs.pop('user', None)
        super(CropForm, self).__init__(*args, **kwargs)
        
        if user and self.instance.pk:
            existing_crop_types = Crop.objects.filter(farmer=user).exclude(pk=self.instance.pk).values_list('crop_type', flat=True)
            self.fields['crop_type'].queryset = CropType.objects.exclude(id__in=existing_crop_types)
        elif user:
            existing_crop_types = Crop.objects.filter(farmer=user).values_list('crop_type', flat=True)
            self.fields['crop_type'].queryset = CropType.objects.exclude(id__in=existing_crop_types)

class UpdateCropStockForm(forms.ModelForm):
    class Meta:
        model = Crop
        fields = ['stock']
        widgets = {
            'stock': forms.NumberInput(attrs={'class': 'form-control', 'min': '0'}),
        }

class PurchaseCropForm(forms.Form):
    quantity = forms.IntegerField(min_value=1, widget=forms.NumberInput(attrs={'class': 'form-control', 'min': '1'}))
    seller = forms.ModelChoiceField(queryset=None, widget=forms.Select(attrs={'class': 'form-control'}))

    def __init__(self, *args, crop_type=None, user=None, **kwargs):
        self.crop_type = crop_type
        self.user = user
        super(PurchaseCropForm, self).__init__(*args, **kwargs)
        
        if crop_type:
            self.fields['seller'].queryset = CustomUser.objects.filter(
                crops__crop_type=crop_type,
                crops__stock__gt=0
            ).distinct()
            self.fields['seller'].label_from_instance = lambda obj: f"{obj.username} (Stock: {obj.crops.get(crop_type=crop_type).stock})"

    def clean(self):
        cleaned_data = super().clean()
        quantity = cleaned_data.get('quantity')
        seller = cleaned_data.get('seller')
        
        if not self.crop_type or not self.user or not seller:
            raise forms.ValidationError('Invalid crop type, user, or seller')
        
        try:
            crop = Crop.objects.get(crop_type=self.crop_type, farmer=seller)
            
            if quantity > crop.stock:
                raise forms.ValidationError(f'Only {crop.stock} units available from this seller')
            
            total_cost = crop.price_per_unit * Decimal(quantity)
            if self.user.ewallet_balance < total_cost:
                raise forms.ValidationError(f'Insufficient balance. Required: {total_cost}, Available: {self.user.ewallet_balance}')
                
            cleaned_data['crop'] = crop
            cleaned_data['total_cost'] = total_cost
            
        except Crop.DoesNotExist:
            raise forms.ValidationError('Selected seller does not have this crop')
            
        return cleaned_data

class PreOrderCropForm(forms.Form):
    quantity = forms.IntegerField(min_value=1, widget=forms.NumberInput(attrs={'class': 'form-control', 'min': '1'}))
    seller = forms.ModelChoiceField(queryset=None, widget=forms.Select(attrs={'class': 'form-control'}))

    def __init__(self, *args, crop_type=None, user=None, **kwargs):
        self.crop_type = crop_type
        self.user = user
        super(PreOrderCropForm, self).__init__(*args, **kwargs)
        
        if crop_type:
            self.fields['seller'].queryset = CustomUser.objects.filter(
                crops__crop_type=crop_type
            ).distinct()
            self.fields['seller'].label_from_instance = lambda obj: f"{obj.username} (Price: Rp{obj.crops.get(crop_type=crop_type).price_per_unit})"

    def clean(self):
        cleaned_data = super().clean()
        quantity = cleaned_data.get('quantity')
        seller = cleaned_data.get('seller')
        
        if not self.crop_type or not self.user or not seller:
            raise forms.ValidationError('Invalid crop type, user, or seller')
        
        try:
            crop = Crop.objects.get(crop_type=self.crop_type, farmer=seller)
            
            total_cost = crop.price_per_unit * Decimal(quantity)
            if self.user.ewallet_balance < total_cost:
                raise forms.ValidationError(f'Insufficient balance. Required: {total_cost}, Available: {self.user.ewallet_balance}')
                
            cleaned_data['crop'] = crop
            cleaned_data['total_cost'] = total_cost
            
        except Crop.DoesNotExist:
            raise forms.ValidationError('Selected seller does not have this crop')
            
        return cleaned_data

class TopUpForm(forms.ModelForm):
    class Meta:
        model = EWalletTopUp
        fields = ['amount']
        widgets = {
            'amount': forms.NumberInput(attrs={'class': 'form-control', 'min': '0.01', 'step': '0.01'}),
        }