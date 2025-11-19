/*
Copyright © 2025 ESO Maintainer Team

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package kms provides functionality for decrypting secrets using AWS Key Management Service.
package kms

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

var (
	// https://github.com/external-secrets/external-secrets/issues/644
	_   esv1.SecretsClient = &KMS{}
	log                    = ctrl.Log.WithName("provider").WithName("kms")
)

// KMS is a provider for AWS KMS.
type KMS struct {
	cfg          *aws.Config
	client       KMSInterface
	referentAuth bool
	prefix       string
}

// KMSInterface is a subset of the KMS API.
type KMSInterface interface {
	Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// New constructs a KMS Provider.
func New(_ context.Context, cfg *aws.Config, prefix string, referentAuth bool) (*KMS, error) {
	return &KMS{
		cfg: cfg,
		client: kms.NewFromConfig(*cfg, func(o *kms.Options) {
			o.EndpointResolverV2 = customEndpointResolver{}
		}),
		referentAuth: referentAuth,
		prefix:       prefix,
	}, nil
}

// GetSecret decrypts a cyphertext using the KMS provider.
func (k *KMS) GetSecret(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
	bytes, err := base64.StdEncoding.DecodeString(ref.Key)
	if err != nil {
		return nil, err
	}
	data, err := k.client.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: bytes})
	if err != nil {
		return nil, err
	}
	return data.Plaintext, nil
}

// GetSecretMap returns multiple k/v pairs from the provider.
func (k *KMS) GetSecretMap(_ context.Context, ref esv1.ExternalSecretDataRemoteRef) (map[string][]byte, error) {
	log.Info("GetSecretMap", "ref", ref)
	return nil, fmt.Errorf("GetSecretMap not implemented for KMS provider")
}

// GetAllSecrets returns multiple k/v pairs from the provider.
func (k *KMS) GetAllSecrets(_ context.Context, _ esv1.ExternalSecretFind) (map[string][]byte, error) {
	return nil, fmt.Errorf("GetAllSecrets not implemented for KMS provider")
}

// PushSecret pushes a secret to the provider.
func (k *KMS) PushSecret(_ context.Context, _ *corev1.Secret, _ esv1.PushSecretData) error {
	return fmt.Errorf("PushSecret not implemented for KMS provider")
}

// DeleteSecret deletes a secret from the provider.
func (k *KMS) DeleteSecret(_ context.Context, _ esv1.PushSecretRemoteRef) error {
	return fmt.Errorf("DeleteSecret not implemented for KMS provider")
}

// SecretExists checks if a secret exists in the provider.
func (k *KMS) SecretExists(_ context.Context, _ esv1.PushSecretRemoteRef) (bool, error) {
	return false, fmt.Errorf("SecretExists not implemented for KMS provider")
}

// Validate validates the provider configuration.
func (k *KMS) Validate() (esv1.ValidationResult, error) {
	// skip validation if using referent auth (IRSA, pod identity, etc.)
	if k.referentAuth {
		return esv1.ValidationResultUnknown, nil
	}
	_, err := k.cfg.Credentials.Retrieve(context.Background())
	if err != nil {
		return esv1.ValidationResultError, err
	}
	return esv1.ValidationResultReady, nil
}

// Capabilities returns the provider's capabilities.
func (k *KMS) Capabilities() esv1.SecretStoreCapabilities {
	return esv1.SecretStoreReadOnly
}

// Close closes the provider client.
func (k *KMS) Close(_ context.Context) error {
	return nil
}
