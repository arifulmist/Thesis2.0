import type { Metadata } from "next";
import { Audiowide } from "next/font/google";
import "./globals.css";

const display = Audiowide({ weight: "400", subsets: ["latin"], display: "swap", variable: "--font-audiowide" });

export const metadata: Metadata = {
  title: "Bormo · Exposure & Compliance Management",
  description: "Bormo — continuous compliance monitoring, explainable risk scoring, verified exposure analysis and bounded autonomous remediation.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`dark ${display.variable}`}>
      <body className="min-h-screen font-sans">{children}</body>
    </html>
  );
}
