package liveentry

import (
	"context"
	"errors"
	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/affiliate"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/feedback"
	"openwises/platform/internal/hub"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/paymentsvc"
	"openwises/platform/internal/seatcheckout"
)

func (asm *Assembly) initializeCompletionServices(accounts adminpages.AccountsPort) error {
	service, err := feedback.New(asm.Accounts, true, feedback.Options{
		Repository:          asm.Options.FeedbackRepository,
		AuthorizeManagement: configchannel.AuthorizeManagementActor,
	})
	if err != nil {
		return err
	}
	manual := seatcheckout.ManualManager{DB: asm.Accounts.DB(), S: func() *seatcheckout.Service { return asm.Accounts.SeatCheckout(nil) }, Authorize: configchannel.AuthorizeManagementActor}
	if asm.Hub != nil {
		manual.NodeConfig = asm.Hub.NodeConfig // manualseats.share_grant (go-centre-89)
	}
	asm.Business.ManualSeats = manual
	asm.Feedback = service
	asm.Business.Feedback = service
	if asm.Hub != nil && asm.Hub.NodeConfig != nil {
		asm.Business.Relays = nodeconfig.RelayManager{S: asm.Hub.NodeConfig, Authorize: configchannel.AuthorizeManagementActor}
	}
	if asm.Hub == nil || asm.Hub.Orders == nil {
		return nil
	}
	if asm.Affiliate == nil || !asm.Affiliate.UsesAccountsDB(asm.Accounts.DB()) {
		return errors.New("Software payment affiliate store mismatch")
	}
	payments, err := paymentsvc.New(asm.Accounts, paymentsvc.Options{
		BaseURL:           asm.Accounts.Origin,
		CollectionEnabled: asm.Options.EnablePayments,
		Transport:         asm.Options.PaymentTransport,
		HTTPTransport:     asm.Options.PaymentHTTPTransport,
		Projector:         hub.NewPaymentProjector(asm.Hub.Orders),
		Accrual:           softwarePaymentAccrual{asm.Affiliate},
		OnTerminal:        asm.Affiliate.ReverseSoftwareOrderInTx,
		AuthorizeAdmin:    configchannel.AuthorizeManagementActor,
	})
	if err != nil {
		return err
	}
	if err = payments.Initialize(); err != nil {
		return err
	}
	asm.Affiliate.RequireSoftwareLedger()
	asm.Payments = payments
	asm.Business.SoftwarePayments, err = adminpages.NewSoftwarePaymentManagement(accounts, payments, asm.Options.EnablePayments, configchannel.AuthorizeManagementActor)
	return err
}

type softwarePaymentAccrual struct{ service *affiliate.Service }

func (a softwarePaymentAccrual) Accrue(order paymentsvc.Order) error {
	if a.service == nil {
		return nil
	}
	_, err := a.service.Accrue(context.Background(), affiliate.OrderFact{OwnerID: order.OwnerID, ID: order.ID, Amount: order.Amount, Currency: order.Currency})
	return err
}
