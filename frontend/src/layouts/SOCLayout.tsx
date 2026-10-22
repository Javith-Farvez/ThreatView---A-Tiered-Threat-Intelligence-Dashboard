import React from 'react';
import { TopBar } from '../components/TopBar';
import { Sidebar } from '../components/Sidebar';

interface SOCLayoutProps {
  children: React.ReactNode;
}

export const SOCLayout: React.FC<SOCLayoutProps> = ({ children }) => {
  return (
    <div className="min-h-screen bg-[#060913] text-slate-100 flex flex-col font-sans">
      <TopBar />
      <div className="flex flex-1">
        <div className="hidden md:block">
          <Sidebar />
        </div>
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl mx-auto w-full">
          {children}
        </main>
      </div>
    </div>
  );
};
