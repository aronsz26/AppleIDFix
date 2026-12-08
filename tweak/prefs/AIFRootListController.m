#import <UIKit/UIKit.h>

// own minimal decl, theos' Preferences headers don't build against the 9.3 sdk
@interface PSListController : UIViewController
- (NSArray *)loadSpecifiersFromPlistName:(NSString *)name target:(id)target;
@end

@interface AIFRootListController : PSListController
@end

@implementation AIFRootListController
- (id)specifiers {
    id s = [self valueForKey:@"_specifiers"];
    if (!s) {
        s = [self loadSpecifiersFromPlistName:@"Root" target:self];
        [self setValue:s forKey:@"_specifiers"];
    }
    return s;
}
@end
