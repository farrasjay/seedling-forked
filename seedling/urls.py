from django.urls import path
from .views import (
    CustomLoginView, logout_view, register, dashboard,
    buyer_dashboard, purchase_crop, preorder_crop, transaction_history, topup_ewallet,
    farmer_dashboard, add_crop, update_crop_stock, add_crop_type, view_crop_details, home
)

urlpatterns = [
    path('register/', register, name='register'),
    path('login/', CustomLoginView.as_view(), name='login'),
    path('logout/', logout_view, name='logout'),

    path('', home, name='home'),  
    path('home/', home, name='home'),
    
    path('dashboard/', dashboard, name='dashboard'),
    
    path('buyer/dashboard/', buyer_dashboard, name='buyer_dashboard'),
    path('buyer/crop/<int:crop_type_id>/', view_crop_details, name='view_crop_details'),
    path('buyer/purchase/<int:crop_type_id>/', purchase_crop, name='purchase_crop'),
    path('buyer/preorder/<int:crop_type_id>/', preorder_crop, name='preorder_crop'),
    path('buyer/transactions/', transaction_history, name='transaction_history'),
    path('buyer/topup/', topup_ewallet, name='topup_ewallet'),
    
    path('farmer/dashboard/', farmer_dashboard, name='farmer_dashboard'),
    path('farmer/crop-type/add/', add_crop_type, name='add_crop_type'),
    path('farmer/crop/add/', add_crop, name='add_crop'),
    path('farmer/crop/update-stock/<int:crop_id>/', update_crop_stock, name='update_crop_stock'),
]