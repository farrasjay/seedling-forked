from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, logout
from django.contrib.auth.views import LoginView
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.contrib import messages
from django.db import transaction
from django.urls import reverse
from .forms import (
    RegistrationForm, CustomLoginForm, CropForm, UpdateCropStockForm, 
    PurchaseCropForm, PreOrderCropForm, TopUpForm, CropTypeForm
)
from .models import Crop, Transaction, CropType

class CustomLoginView(LoginView):
    template_name = 'login.html'
    authentication_form = CustomLoginForm
    
    def get_success_url(self):
        return reverse('dashboard')

def home(request):
    return render(request, 'home.html')

def register(request):
    if request.method == 'POST':
        form = RegistrationForm(request.POST)
        if form.is_valid():
            user = form.save(commit=False)
            if user.role == 'admin':
                user.is_staff = True
            user.save()
            login(request, user)
            return redirect('dashboard')
    else:
        form = RegistrationForm()
    return render(request, 'register.html', {'form': form})

def logout_view(request):
    logout(request)
    return redirect('login')

@login_required
def dashboard(request):
    if request.user.role == 'user':
        return redirect('buyer_dashboard')
    elif request.user.role == 'admin':
        return redirect('farmer_dashboard')
    else:
        return HttpResponseForbidden("Invalid role")

@login_required
def buyer_dashboard(request):
    if request.user.role != 'user':
        return HttpResponseForbidden("Access denied")
    
    all_crop_types = CropType.objects.all()
    for ct in all_crop_types:
        crops = ct.crops.all()
        for crop in crops:
            print(f"    - {crop.farmer.username}: stock={crop.stock}, price={crop.price_per_unit}")
    
    available_crop_types = CropType.objects.filter(crops__stock__gt=0).distinct()
    
    out_of_stock_crop_types = CropType.objects.exclude(
        id__in=available_crop_types.values_list('id', flat=True)
    )
    
    transactions = Transaction.objects.filter(buyer=request.user).order_by('-created_at')
    
    context = {
        'user': request.user,
        'available_crop_types': available_crop_types,
        'out_of_stock_crop_types': out_of_stock_crop_types,
        'transactions': transactions,
        'debug_info': {
            'all_crop_types_count': all_crop_types.count(),
            'all_crops_count': Crop.objects.count(),
        }
    }
    return render(request, 'buyer/dashboard.html', context)

@login_required
def view_crop_details(request, crop_type_id):
    if request.user.role != 'user':
        return HttpResponseForbidden("Access denied")
        
    crop_type = get_object_or_404(CropType, pk=crop_type_id)
    available_crops = Crop.objects.filter(crop_type=crop_type, stock__gt=0).order_by('price_per_unit')
    
    context = {
        'crop_type': crop_type,
        'available_crops': available_crops,
    }
    return render(request, 'buyer/crop_details.html', context)

@login_required
def purchase_crop(request, crop_type_id):
    if request.user.role != 'user':
        return HttpResponseForbidden("Access denied")
    
    crop_type = get_object_or_404(CropType, pk=crop_type_id)
    
    if not Crop.objects.filter(crop_type=crop_type, stock__gt=0).exists():
        messages.error(request, "This crop is out of stock from all farmers. Consider pre-ordering instead.")
        return redirect('buyer_dashboard')
    
    if request.method == 'POST':
        form = PurchaseCropForm(request.POST, crop_type=crop_type, user=request.user)
        if form.is_valid():
            quantity = form.cleaned_data['quantity']
            crop = form.cleaned_data['crop']
            total_cost = form.cleaned_data['total_cost']
            
            with transaction.atomic():
                request.user.ewallet_balance -= total_cost
                request.user.save()
                
                farmer = crop.farmer
                farmer.ewallet_balance += total_cost
                farmer.save()
                
                crop.stock -= quantity
                crop.save()
                
                Transaction.objects.create(
                    buyer=request.user,
                    crop=crop,
                    quantity=quantity,
                    total_price=total_cost,
                    status='completed',
                    transaction_type='purchase'
                )
            
            messages.success(request, f"Successfully purchased {quantity} units of {crop_type.name} from {crop.farmer.username}")
            return redirect('buyer_dashboard')
    else:
        form = PurchaseCropForm(crop_type=crop_type, user=request.user)
    
    context = {
        'form': form,
        'crop_type': crop_type,
    }
    return render(request, 'buyer/purchase_crop.html', context)

@login_required
def preorder_crop(request, crop_type_id):
    if request.user.role != 'user':
        return HttpResponseForbidden("Access denied")
    
    crop_type = get_object_or_404(CropType, pk=crop_type_id)
    
    if request.method == 'POST':
        form = PreOrderCropForm(request.POST, crop_type=crop_type, user=request.user)
        if form.is_valid():
            quantity = form.cleaned_data['quantity']
            crop = form.cleaned_data['crop']
            total_cost = form.cleaned_data['total_cost']
            
            with transaction.atomic():
                request.user.ewallet_balance -= total_cost
                request.user.save()
                
                Transaction.objects.create(
                    buyer=request.user,
                    crop=crop,
                    quantity=quantity,
                    total_price=total_cost,
                    status='pending',
                    transaction_type='pre_order'
                )
            
            messages.success(request, f"Successfully pre-ordered {quantity} units of {crop_type.name} from {crop.farmer.username}")
            return redirect('buyer_dashboard')
    else:
        form = PreOrderCropForm(crop_type=crop_type, user=request.user)
    
    context = {
        'form': form,
        'crop_type': crop_type,
    }
    return render(request, 'buyer/preorder_crop.html', context)

@login_required
def transaction_history(request):
    if request.user.role != 'user':
        return HttpResponseForbidden("Access denied")
    
    transactions = Transaction.objects.filter(buyer=request.user).order_by('-created_at')
    
    context = {
        'transactions': transactions
    }
    return render(request, 'buyer/transaction_history.html', context)

@login_required
def topup_ewallet(request):
    if request.method == 'POST':
        form = TopUpForm(request.POST)
        if form.is_valid():
            topup = form.save(commit=False)
            topup.user = request.user
            topup.status = 'completed'
            topup.save()
            
            request.user.ewallet_balance += topup.amount
            request.user.save()
            
            messages.success(request, f"Successfully added {topup.amount} to your e-wallet")
            return redirect('buyer_dashboard')
    else:
        form = TopUpForm()
    
    context = {
        'form': form
    }
    return render(request, 'buyer/topup.html', context)

@login_required
def farmer_dashboard(request):
    if request.user.role != 'admin':
        return HttpResponseForbidden("Access denied")
    
    my_crops = Crop.objects.filter(farmer=request.user).order_by('-created_at')
    
    all_crop_types = CropType.objects.all().order_by('name')
    my_crop_type_ids = my_crops.values_list('crop_type_id', flat=True)
    
    for crop_type in all_crop_types:
        crop_type.is_selling = crop_type.id in my_crop_type_ids
    
    pending_orders = Transaction.objects.filter(
        crop__farmer=request.user, 
        status='pending', 
        transaction_type='pre_order'
    ).order_by('created_at')
    
    context = {
        'user': request.user,
        'my_crops': my_crops,
        'all_crop_types': all_crop_types,
        'pending_orders': pending_orders
    }
    return render(request, 'farmer/dashboard.html', context)

@login_required
def add_crop_type(request):
    if request.user.role != 'admin':
        return HttpResponseForbidden("Access denied")
    
    if request.method == 'POST':
        form = CropTypeForm(request.POST)
        if form.is_valid():
            form.save()
            messages.success(request, f"Successfully added new crop type: {form.cleaned_data['name']}")
            return redirect('farmer_dashboard')
    else:
        form = CropTypeForm()
    
    context = {
        'form': form
    }
    return render(request, 'farmer/add_crop_type.html', context)

@login_required
def add_crop(request):
    if request.user.role != 'admin':
        return HttpResponseForbidden("Access denied")
    
    if request.method == 'POST':
        form = CropForm(request.POST, user=request.user)
        if form.is_valid():
            crop = form.save(commit=False)
            crop.farmer = request.user
            crop.save()
            
            process_pending_preorders(crop)
            
            messages.success(request, f"Successfully added {crop.crop_type.name} to your listings")
            return redirect('farmer_dashboard')
    else:
        form = CropForm(user=request.user)
    
    context = {
        'form': form,
        'action': 'Add'
    }
    return render(request, 'farmer/crop_form.html', context)

@login_required
def update_crop_stock(request, crop_id):
    if request.user.role != 'admin':
        return HttpResponseForbidden("Access denied")
    
    crop = get_object_or_404(Crop, pk=crop_id, farmer=request.user)
    
    if request.method == 'POST':
        form = UpdateCropStockForm(request.POST, instance=crop)
        if form.is_valid():
            old_stock = crop.stock
            new_stock = form.cleaned_data['stock']
            
            print(f"\n======= UPDATING STOCK =======")
            print(f"Crop ID: {crop.id}, Old stock: {old_stock}, New stock: {new_stock}")
            
            crop = form.save()
            
            if crop.stock > 0:
                print(f"Stock is {crop.stock} - looking for pending pre-orders")
                
                pending_orders = Transaction.objects.filter(
                    crop=crop,
                    status='pending',
                    transaction_type='pre_order'
                ).order_by('created_at')
                
                print(f"Found {pending_orders.count()} pending pre-orders")
                
                remaining_stock = crop.stock
                orders_processed = 0
                
                for order in pending_orders:
                    print(f"Checking order ID: {order.id}, Quantity: {order.quantity}, Remaining stock: {remaining_stock}")
                    
                    if remaining_stock >= order.quantity:
                        print(f"Processing order ID: {order.id}")
                        
                        farmer = crop.farmer
                        farmer.ewallet_balance += order.total_price
                        farmer.save()
                        
                        print(f"Credited farmer {farmer.username} with Rp {order.total_price}")
                        
                        order.status = 'completed'
                        order.save()
                        
                        remaining_stock -= order.quantity
                        orders_processed += 1
                        
                        print(f"Order completed. Remaining stock: {remaining_stock}")
                    else:
                        print(f"Insufficient stock for order ID: {order.id}")
                
                if orders_processed > 0:
                    print(f"Updating crop stock from {crop.stock} to {remaining_stock}")
                    crop.stock = remaining_stock
                    crop.save()
                    
                    print(f"Processed {orders_processed} orders, final stock: {crop.stock}")
            
            messages.success(request, f"Stock updated for {crop.crop_type.name}")
            return redirect('farmer_dashboard')
        else:
            messages.error(request, "Form validation failed. Please check your input.")

    else:
        form = UpdateCropStockForm(instance=crop)
    
    context = {
        'form': form,
        'crop': crop,
        'pending_orders': Transaction.objects.filter(
            crop=crop, 
            status='pending',
            transaction_type='pre_order'
        ).order_by('created_at')
    }
    return render(request, 'farmer/update_stock.html', context)

def process_pending_preorders(crop):
    """Process pending pre-orders in FIFO order until stock runs out"""
    print("\n======= DEBUG: PROCESS PENDING PRE-ORDERS =======")
    print(f"Processing for crop ID: {crop.id}, Type: {crop.crop_type.name}, Stock: {crop.stock}")
    
    if crop.stock <= 0:
        print("Stock is 0 or negative, returning without processing")
        return
        
    from django.db import connection
    print("SQL Query about to be executed:")
    pending_orders = Transaction.objects.filter(
        crop=crop,
        status='pending',
        transaction_type='pre_order'
    ).order_by('created_at')
    
    print(f"Found {pending_orders.count()} pending orders for this crop")
    print("SQL query that was executed:")
    print(connection.queries[-1]['sql'])
    
    if not pending_orders.exists():
        print("No pending orders found for this crop")
        return
    
    for order in pending_orders:
        print(f"Processing order ID: {order.id}, Quantity: {order.quantity}, Available stock: {crop.stock}")
        if crop.stock >= order.quantity:
            print(f"Fulfilling order {order.id}")
            order.status = 'completed'
            order.save()
            
            previous_stock = crop.stock
            crop.stock -= order.quantity
            crop.save()
            
            print(f"Order {order.id} fulfilled. Stock reduced from {previous_stock} to {crop.stock}")
            
            if crop.stock <= 0:
                print("Stock is now 0 or negative, breaking loop")
                break
        else:
            print(f"Insufficient stock for order {order.id}. Needed: {order.quantity}, Available: {crop.stock}")