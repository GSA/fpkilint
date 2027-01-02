from django.shortcuts import render, redirect
from fpkilint.html_output import *
from django.http import HttpResponse, JsonResponse, HttpResponseRedirect
from .forms import UploadFileForm
from fpkilint import PROFILE_CATALOG_PATH
from .profile_suggest import suggest_profile
import json


def dashboard(request):
    with open(PROFILE_CATALOG_PATH) as f:
        profiles = f.read()

    form = UploadFileForm()

    return render(request, 'upload.html', {'form': form, 'profiles': profiles})


def upload_file(request):
    with open(PROFILE_CATALOG_PATH) as f:
        profiles = f.read()

    if request.method == 'POST':
        form = UploadFileForm(request.POST, request.FILES)
        if form.is_valid():
            file = request.FILES['file']
            try:
                cert = parse_certificate(file.read())
            except:
                return HttpResponse(
                    "<div class='callout callout-danger' style=border-radius:5px;>File could not be parsed</div>")

            profile = int(form.cleaned_data['profile'])
            type = int(form.cleaned_data['type'])
            version = int(form.cleaned_data['version'])
            data = json.loads(profiles)

            try:
                template = data['profiles'][profile]['versions'][version]['cert_types'][type]['template']
            except:
                return HttpResponse("<div class='callout callout-danger' style=border-radius:5px;>Invalid Template</div>")

            # rows, type, string, url, short_name = analyze_certificate(cert, template)

            try:
                rows, type, string, url, short_name = analyze_certificate(cert, template)
            except:
                return HttpResponse(
                    "<div class='callout callout-danger' style=border-radius:5px;>Unrecoverable Error</div>")

            return render(request, 'result.html', {'rows': rows, 'type': type, 'string': string, 'url': url,
                                                   'short_name': short_name})
        else:
            return HttpResponse("<div class='callout callout-danger' style=border-radius:5px;>You must select a profile.</div>")
    else:
        return HttpResponse("<div class='callout callout-danger' style=border-radius:5px;>Invalid Request (not POST)</div>")


def suggest(request):
    if request.method != 'POST':
        return JsonResponse({'error': 'Method not allowed'}, status=405)

    uploaded = request.FILES.get('file')
    if uploaded is None:
        return JsonResponse({'error': 'No certificate file provided'}, status=400)

    try:
        cert = parse_certificate(uploaded.read())
    except Exception:
        return JsonResponse({'error': 'File could not be parsed'}, status=400)

    with open(PROFILE_CATALOG_PATH) as f:
        profiles_data = json.loads(f.read())

    try:
        profile_idx, version_idx, type_idx, reason = suggest_profile(cert, profiles_data)
    except Exception:
        # some damaged certificates only fail once their extensions are read
        return JsonResponse({'error': 'Certificate could not be read'}, status=400)

    prof = profiles_data['profiles'][profile_idx]
    ver = prof['versions'][version_idx]
    ct = ver['cert_types'][type_idx]
    return JsonResponse({
        'profile': profile_idx,
        'version': version_idx,
        'type': type_idx,
        'profile_name': prof['name'],
        'version_name': ver['version'],
        'cert_type': ct['cert_type'],
        'reason': reason,
    })


def help(request):
    return render(request, 'help.html')

def privacy(request):
    return render(request, 'privacy-policy.html')

def contact(request):
    return render(request, 'contact-us.html')
