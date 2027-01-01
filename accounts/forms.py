from django import forms
from django.core.exceptions import ValidationError
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import UserCreationForm
from django.db.models import Q

from .models import Profile


class MessageForm(forms.Form):

    username = forms.CharField(
        max_length=50,
        label="Your username",
    )

    message = forms.CharField(
        max_length=500,
        label="Your message",
        widget=forms.Textarea,
    )

    rate = forms.IntegerField(
        min_value=0,
        max_value=10,
        label="Rate out of 10",
        required=False,
    )

    def clean_username(self):

        username = self.cleaned_data["username"]

        reserved_usernames = ["admin", "administrator", "root"]

        if username.lower() in reserved_usernames:
            raise ValidationError("This username is reserved!")

        return username

    def clean(self):

        cleaned_data = super().clean()

        message = cleaned_data.get("message")
        rate = cleaned_data.get("rate")

        if rate is not None and message and len(message.strip()) < 20:

            raise ValidationError(
                "Please provide at least 20 characters when submitting a rating."
            )

        return cleaned_data


class RegisterForm(UserCreationForm):

    email = forms.EmailField(
        required=True,
        label="Email address"
    )

    class Meta(UserCreationForm.Meta):

        model = get_user_model()

        fields = ("username", "email")

    def clean_email(self):

        email = self.cleaned_data["email"].strip().lower()

        User = get_user_model()

        email_in_use = User.objects.filter(
            Q(email__iexact=email)
            | Q(pending_email__iexact=email)
        ).exists()

        if email_in_use:

            raise ValidationError(
                "This email address is already registered or reserved by another account."
            )

        return email


class ResendVerificationForm(forms.Form):

    email = forms.EmailField(
        required=True,
        label="Email address"
    )

    def clean_email(self):

        email = self.cleaned_data["email"].strip().lower()

        return email


class ProfileForm(forms.ModelForm):

    class Meta:

        model = Profile

        fields = ("display_name", "bio")


class EmailChangeForm(forms.Form):

    new_email = forms.EmailField(
        required=True,
        label="New email address",
        widget=forms.EmailInput(
            attrs={
                "autocomplete": "email",
            }
        ),
    )

    current_password = forms.CharField(
        required=True,
        label="Current password",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "current-password",
            }
        ),
    )

    def __init__(self, *args, user, **kwargs):

        self.user = user

        super().__init__(*args, **kwargs)

    def clean_new_email(self):

        new_email = self.cleaned_data["new_email"].strip().lower()

        User = get_user_model()

        if new_email == self.user.email.strip().lower():

            raise ValidationError(
                "This is already your current email address."
            )

        conflicting_user = User.objects.filter(
            Q(email__iexact=new_email)
            | Q(pending_email__iexact=new_email)
        ).exclude(
            pk=self.user.pk
        ).exists()

        if conflicting_user:

            raise ValidationError(
                "This email address is already registered or reserved by another account."
            )

        return new_email

    def clean_current_password(self):

        password = self.cleaned_data["current_password"]

        if not self.user.has_usable_password():

            raise ValidationError(
                "Your account does not have a usable password."
            )

        if not self.user.check_password(password):

            raise ValidationError(
                "Your current password is incorrect."
            )

        return password