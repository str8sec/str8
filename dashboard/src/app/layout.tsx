import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "str8 - Security Threat Response",
  description:
    "str8 Security Console (Security Threat Response): status agent, security events, integrity monitoring, threat intelligence, dan orkestrasi otomatis.",
};

export const viewport: Viewport = {
  themeColor: "#2A7EFB",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="h-full bg-[#F5F7FA] text-[#1A1C21]">
      <body className="min-h-full flex flex-col bg-[#F5F7FA] text-[#1A1C21] antialiased">
        {children}
      </body>
    </html>
  );
}
