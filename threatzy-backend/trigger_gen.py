from app import create_app
from app.delta.generator import generate_full_snapshot, generate_deltas

def main():
    app = create_app('development')
    with app.app_context():
        data_dir = app.config['DATA_DIR']
        keys_dir = app.config['KEYS_DIR']
        sig_dir = app.config['SIG_DIR']
        
        print("Running full snapshot...")
        generate_full_snapshot(data_dir, keys_dir, sig_dir)
        
        print("Running deltas...")
        generate_deltas(data_dir, keys_dir, sig_dir)
        
        print("Done!")

if __name__ == '__main__':
    main()
