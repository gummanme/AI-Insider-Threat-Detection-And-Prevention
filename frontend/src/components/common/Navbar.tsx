import React from 'react';

interface NavbarProps {
  title: string;
  subtitle?: string;
  onSignOut?: () => void;
}

const Navbar: React.FC<NavbarProps> = ({ title, subtitle, onSignOut }) => {
  return (
    <header className="navbar" role="banner">
      <div>
        <div className="navbar-title">{title}</div>
        {subtitle && <div className="navbar-subtitle">{subtitle}</div>}
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
        {onSignOut && <button className="text-button navbar-signout" onClick={onSignOut}>Sign out</button>}
      </div>
    </header>
  );
};

export default Navbar;
