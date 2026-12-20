/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */
import React from 'react';
import { PlatformProvider, usePlatform } from './context/PlatformContext.tsx';
import { WebsiteShell } from './components/website/WebsiteShell.tsx';
import {
  CategoriesPage,
  FoodDetailsPage,
  HomePage,
  RestaurantDetailsPage,
  RestaurantsPage,
  SearchResultsPage,
} from './components/website/WebsiteDiscoveryPages.tsx';
import { CitiesPage, CityRestaurantsPage } from './components/website/CitiesPages.tsx';
import {
  AuthPage,
  CartPage,
  CheckoutPage,
  OrderTrackingPage,
} from './components/website/WebsiteOrderingPages.tsx';
import {
  AboutPage,
  BecomePartnerPage,
  BecomeRiderPage,
  ContactPage,
  DownloadAppsPage,
  FaqsPage,
  PrivacyPolicyPage,
  TermsPage,
} from './components/website/WebsiteInfoPages.tsx';
import { CustomerApp } from './components/apps/CustomerApp.tsx';
import { VendorApp } from './components/apps/VendorApp.tsx';
import { RiderApp } from './components/apps/RiderApp.tsx';
import { AdminDashboard } from './components/admin/AdminDashboard.tsx';
import { AdminLoginPage } from './components/admin/AdminLoginPage.tsx';
import { FoodCustomizationModal } from './components/FoodCustomizationModal.tsx';

const PlatformRouter: React.FC = () => {
  const {
    loading,
    portal,
    webPage,
    adminSession,
    customizingTarget,
    closeCustomizer,
    addToCart,
    toast,
  } = usePlatform();

  if (loading) {
    return (
      <div className="min-h-screen bg-[#FAF6EC] flex items-center justify-center">
        <div className="text-center space-y-2">
          <div className="font-display text-2xl font-extrabold text-[#1B4D2B]">
            Go <span className="text-[#2E7D32]">&amp;</span> Grab
          </div>
          <p className="text-xs text-slate-500">Connecting kitchens, riders, and live orders...</p>
        </div>
      </div>
    );
  }

  const renderWebsitePage = () => {
    switch (webPage) {
      case 'home':
        return <HomePage />;
      case 'about':
        return <AboutPage />;
      case 'restaurants':
        return <RestaurantsPage />;
      case 'categories':
        return <CategoriesPage />;
      case 'cities':
        return <CitiesPage />;
      case 'city_stores':
        return <CityRestaurantsPage />;
      case 'restaurant_details':
        return <RestaurantDetailsPage />;
      case 'food_details':
        return <FoodDetailsPage />;
      case 'search':
        return <SearchResultsPage />;
      case 'cart':
        return <CartPage />;
      case 'checkout':
        return <CheckoutPage />;
      case 'auth':
        return <AuthPage />;
      case 'track':
        return <OrderTrackingPage />;
      case 'become_partner':
        return <BecomePartnerPage />;
      case 'become_rider':
        return <BecomeRiderPage />;
      case 'download_apps':
        return <DownloadAppsPage />;
      case 'contact':
        return <ContactPage />;
      case 'faqs':
        return <FaqsPage />;
      case 'privacy':
        return <PrivacyPolicyPage />;
      case 'terms':
        return <TermsPage />;
    }
  };

  return (
    <>
      {portal === 'website' && <WebsiteShell>{renderWebsitePage()}</WebsiteShell>}
      {portal === 'customer_app' && <CustomerApp />}
      {portal === 'vendor_app' && <VendorApp />}
      {portal === 'rider_app' && <RiderApp />}
      {portal === 'admin_login' && <AdminLoginPage />}
      {portal === 'admin_dashboard' &&
        (adminSession?.role === 'admin' ? <AdminDashboard /> : <AdminLoginPage />)}

      <FoodCustomizationModal
        item={customizingTarget?.item || null}
        restaurant={customizingTarget?.restaurant || null}
        onClose={closeCustomizer}
        onAddToCart={addToCart}
      />

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-20 sm:bottom-6 right-4 sm:right-6 z-50 rounded-xl bg-[#12261C] text-[#FAF6EC] px-4 py-2.5 text-xs sm:text-sm font-medium shadow-lg border border-[#234534]"
        >
          {toast}
        </div>
      )}
    </>
  );
};

export default function App() {
  return (
    <PlatformProvider>
      <PlatformRouter />
    </PlatformProvider>
  );
}
