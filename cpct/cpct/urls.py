"""CPCT URL Configuration

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/2.0/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
# from django.contrib import admin
from django.urls import re_path
from profiles.views import *

urlpatterns = [
    re_path(r'^$', dashboard, name='dashboard'),
    re_path(r'^file/', upload_file, name='upload'),
    re_path(r'^suggest/', suggest, name='suggest'),
    re_path(r'^help/', help, name='help'),
    re_path(r'^privacy-policy/', privacy, name='privacy-policy'),
    re_path(r'^contact-us/', contact, name='contact-us'),
]
